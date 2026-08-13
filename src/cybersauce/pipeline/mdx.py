"""Generate and validate a Digest Feed MDX digest from the posted Slack report.

The LLM writes the complete file (frontmatter + body) per
docs/digest-feed-authoring-spec.md; validate() enforces the
spec strictly before anything is written, because a malformed file blocks the
the site's Cloudflare Pages deploy. URLs are only trusted if they appear in the
source Slack report (anti-fabrication).
"""
from __future__ import annotations

import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import yaml

from cybersauce.models import Config
from cybersauce.pipeline.synthesize import EmptyResponseError, synthesize
from cybersauce.report_context import build_envelope
from cybersauce.segregation import Envelope

# Must match the site category registry (src/content/digests-categories.ts).
CATEGORIES = frozenset(
    {
        "Active Exploits & Incidents",
        "Vulnerabilities & CVEs",
        "Threat Research & Deep Dives",
        "Vendor Bulletins & Advisories",
        "Lesser-Known / Under-Reported",
    }
)
TITLE_MAX = 70
EXCERPT_MAX = 160

_ALLOWED_KEYS = {"title", "excerpt", "date", "top_category", "description", "top_stories", "draft"}
_REQUIRED_KEYS = ("title", "excerpt", "date", "top_category")

_TITLE_LINE_RE = re.compile(r'^(title:\s*")(.*)(")\s*$', re.M)
_TOP_STORY_TITLE_RE = re.compile(r'^top_stories:\n\s*-\s*title:\s*"(.*)"\s*$', re.M)

_UNESCAPED_BRACE_RE = re.compile(r"(?<!\\)[{}]")
# Any unescaped '<' breaks the MDX parser, not just '<'+tag: version
# comparisons like '<= 2.10.4' or '< 2.6.0' fail too. Escape as '\<'.
_UNESCAPED_LT_RE = re.compile(r"(?<!\\)<")
# Every markdown link target, any scheme — non-http(s) schemes (javascript:,
# data:) must be rejected, not just overlooked.
_ALL_LINK_RE = re.compile(r"\]\(([^)\s]+)\)")


def _is_http_url(url) -> bool:
    """Strict http(s) allowlist: absolute URL with a real http/https scheme
    and a host. Rejects javascript:/data:/relative URLs and scheme-lookalikes
    like 'httpanything://' that a startswith('http') check would wave through."""
    if not isinstance(url, str) or not url or any(c.isspace() for c in url):
        return False
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _is_generic_title(title: str) -> bool:
    return "CyberSauce Intel" in title or title[0].isdigit()


# render.story_block()'s line1: "[↑ UPDATE | ]{emoji} {impact} | *{headline}*".
# Impact is a plain int (render.tier_emoji), so parsing it back out is safe.
_STORY_HEADLINE_RE = re.compile(r"^(?:↑ UPDATE \| )?[🔥🚨⚠️📌] (\d+) \| \*(.+?)\*", re.M)


def _unescape_mrkdwn(text: str) -> str:
    """Undo render.escape_mrkdwn so a headline lifted from the Slack report
    reads as plain text in MDX frontmatter (not "&amp;" for "&")."""
    return text.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")


def _best_report_headline(source_report: str) -> str | None:
    """Highest-impact story headline in the deterministically-built Slack
    report, or None if none is found. Last-resort title fallback for
    repair(): the assembly LLM is instructed to keep story blocks verbatim
    (prompts/report.md), so this line survives into the posted report even
    when the MDX model's own top_stories is missing or unusable."""
    best_impact, best_headline = -1, None
    for impact_s, headline in _STORY_HEADLINE_RE.findall(source_report):
        impact = int(impact_s)
        if impact > best_impact:
            best_impact, best_headline = impact, headline
    return _unescape_mrkdwn(best_headline) if best_headline else None


class MdxValidationError(Exception):
    """All rule violations for one generated file, joined into one message."""

    def __init__(self, violations: list[str]):
        self.violations = violations
        super().__init__("; ".join(violations))


def load_template(root: Path) -> str:
    return (root / "prompts" / "mdx.md").read_text(encoding="utf-8")


def build_prompt(template: str, report: str, date_iso: str) -> Envelope:
    # The report is the LLM's own prior output, but it was synthesized FROM
    # untrusted items — transitively tainted, so it rides delimited in the
    # user message. validate() remains the deterministic output gate.
    return build_envelope(
        template, {"report": report, "date_iso": date_iso}, untrusted={"report"}
    )


# Reasoning budget for the MDX call. Its model override may be a reasoning
# model (z-ai/glm-5.2 spent the whole 4000-token completion budget thinking on
# 2026-08-13 and returned empty content twice), and format conversion doesn't
# need deep reasoning.
REASONING_MAX_TOKENS = 1000


def generate(report: str, config: Config, date_iso: str) -> str:
    prompt = build_prompt(load_template(config.root), report, date_iso)
    try:
        return synthesize(
            prompt,
            config,
            model=config.mdx.get("model"),
            max_tokens=4000,
            reasoning={"max_tokens": REASONING_MAX_TOKENS},
        )
    except EmptyResponseError as e:
        # One retry on the main model: a single flaky empty response must not
        # strand a digest that already posted to Slack. Logged so failure
        # frequency stays visible even when the retry rescues the run.
        print(
            f"MDX model returned empty content, retrying on {config.model}: {e}",
            file=sys.stderr,
        )
        return synthesize(prompt, config, max_tokens=4000)


def strip_fences(text: str) -> str:
    """Remove a wrapping ```mdx / ``` fence the model may emit out of habit."""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
    if text.rstrip().endswith("```"):
        text = text.rstrip()[:-3]
    return text.strip()


def _split_front_body(text: str) -> tuple[str, str] | None:
    """(everything through the closing '---' line, body) or None when the
    frontmatter delimiters are missing — validate() reports that separately."""
    if not text.startswith("---\n"):
        return None
    end = text.find("\n---\n", 4)
    if end == -1:
        return None
    return text[: end + 5], text[end + 5 :]


def _escape_body(body: str) -> str:
    r"""Escape the MDX control characters '<', '{' and '}' as '\<', '\{', '\}'.

    Body only, never frontmatter: '\<' inside a YAML double-quoted scalar is a
    scanner error, and MDX does not parse the frontmatter as MDX anyway.
    """
    body = _UNESCAPED_LT_RE.sub(r"\\<", body)
    return _UNESCAPED_BRACE_RE.sub(lambda m: "\\" + m.group(0), body)


def _fit_title(title: str) -> str:
    if len(title) <= TITLE_MAX:
        return title
    cut = title[:TITLE_MAX].rsplit(" ", 1)[0].rstrip(" ,;:—–-")
    while cut.rsplit(" ", 1)[-1].lower() in {"and", "or", "in", "of", "the", "a", "to"}:
        cut = cut.rsplit(" ", 1)[0].rstrip(" ,;:—–-")
    return cut


def repair(text: str, source_report: str = "") -> str:
    r"""Deterministic fixes for LLM slips that validate() would otherwise
    reject.

    1. An over-long frontmatter title (the prompt's 70-char instruction is
       routinely ignored for long enriched headlines) is cut at a word
       boundary with trailing punctuation and dangling connectors dropped.
    2. A generic/timestamped frontmatter title (the model reverts to the
       Slack header's own label instead of the top story's headline) is
       replaced with top_stories[0]'s title — the prompt defines that as the
       same top story, so this is a mechanical substitution, not a guess —
       then fit to TITLE_MAX the same way an overlong title is. When
       top_stories is itself missing or unusable, fall back to the
       highest-impact headline in `source_report` (see
       `_best_report_headline`) — code-computed, so it can't slip the way an
       LLM-chosen title can.
    3. Unescaped '<', '{' and '}' in the body are escaped. CVE descriptions
       carry version comparisons ('marimo < 0.23.15') that reach the model as
       '&lt;' and must come back as '\<'. Escaping is a mechanical
       transformation, so it belongs in code — asking the model for it cost
       10 discarded digests in 46 runs.
    """
    def fit(match: re.Match) -> str:
        title = match.group(2)
        if _is_generic_title(title):
            top_story = _TOP_STORY_TITLE_RE.search(text)
            if top_story:
                title = top_story.group(1)
            else:
                fallback = _best_report_headline(source_report)
                if fallback:
                    title = fallback
        return f"{match.group(1)}{_fit_title(title)}{match.group(3)}"

    text = _TITLE_LINE_RE.sub(fit, text, count=1)
    split = _split_front_body(text)
    if split is None:
        return text
    front, body = split
    return front + _escape_body(body)


def filename_for(now: datetime) -> str:
    return now.strftime("%Y-%m-%d-%H%M") + ".mdx"


def date_iso_for(now: datetime) -> str:
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def validate(text: str, expected_date: str, source_report: str) -> str:
    """Return the normalized file content (single trailing newline) or raise
    MdxValidationError listing every violation."""
    violations: list[str] = []
    text = text.strip()

    if not text.startswith("---\n"):
        raise MdxValidationError(["missing frontmatter delimiters"])
    end = text.find("\n---\n", 4)
    if end == -1:
        if text.endswith("\n---"):
            end = len(text) - 4
        else:
            raise MdxValidationError(["missing closing frontmatter delimiter"])
    raw_front = text[4:end]
    body = text[end + 5 :].strip()

    try:
        front = yaml.safe_load(raw_front)
    except yaml.YAMLError as e:
        raise MdxValidationError([f"frontmatter is not valid YAML: {e}"]) from e
    if not isinstance(front, dict):
        raise MdxValidationError(["frontmatter is not valid YAML mapping"])

    unknown = sorted(set(front) - _ALLOWED_KEYS)
    if unknown:
        violations.append(f"unknown frontmatter key(s): {', '.join(unknown)}")
    for key in _REQUIRED_KEYS:
        if key not in front:
            violations.append(f"missing required frontmatter key: {key}")

    title = front.get("title")
    if "title" in front:
        if not isinstance(title, str) or not title.strip():
            violations.append("title must be a non-empty string")
        elif len(title) > TITLE_MAX:
            violations.append(f"title exceeds {TITLE_MAX} chars")
        elif _is_generic_title(title):
            violations.append("title must be the top story's headline, not a generic/timestamped label")

    excerpt = front.get("excerpt")
    if "excerpt" in front:
        if not isinstance(excerpt, str) or not excerpt.strip():
            violations.append("excerpt must be a non-empty string")
        elif len(excerpt) > EXCERPT_MAX:
            violations.append(f"excerpt exceeds {EXCERPT_MAX} chars")

    if "date" in front:
        date = front["date"]
        if not isinstance(date, str):
            violations.append("date must be quoted (YAML parsed it as a datetime)")
        elif date != expected_date:
            violations.append(f"date must be exactly {expected_date!r}, got {date!r}")

    if "top_category" in front and front["top_category"] not in CATEGORIES:
        violations.append(
            f"top_category {front.get('top_category')!r} is not a registry key"
        )

    if "description" in front and (
        not isinstance(front["description"], str) or not front["description"].strip()
    ):
        violations.append("description must be a non-empty string when present")

    if "draft" in front and not isinstance(front["draft"], bool):
        violations.append("draft must be a boolean when present")

    if "top_stories" in front:
        violations.extend(_check_top_stories(front["top_stories"], source_report))

    violations.extend(_check_body(body, source_report))

    if violations:
        raise MdxValidationError(violations)
    return text + "\n"


def _url_in_report(url: str, source_report: str) -> bool:
    return url.rstrip("/") in source_report


def _check_top_stories(stories, source_report: str) -> list[str]:
    if not isinstance(stories, list) or not stories:
        return ["top_stories must be a non-empty list when present"]
    violations = []
    for i, entry in enumerate(stories):
        where = f"top_stories[{i}]"
        if not isinstance(entry, dict):
            violations.append(f"{where} is not a mapping")
            continue
        unknown = sorted(set(entry) - {"title", "url", "summary"})
        if unknown:
            violations.append(f"{where} has unknown key(s): {', '.join(unknown)}")
        if not isinstance(entry.get("title"), str) or not entry.get("title", "").strip():
            violations.append(f"{where} needs a non-empty title")
        summary = entry.get("summary")
        if not isinstance(summary, str) or not summary.strip():
            violations.append(f"{where} needs a non-empty summary")
        elif "](" in summary or "<" in summary:
            violations.append(f"{where} summary must be plain text (no markdown/links)")
        if "url" in entry:
            url = entry["url"]
            if not _is_http_url(url):
                violations.append(f"{where} url must be an http(s) URL")
            elif not _url_in_report(url, source_report):
                violations.append(
                    f"{where} url {url!r} does not appear in the source report (possible fabrication)"
                )
    return violations


def _check_body(body: str, source_report: str) -> list[str]:
    if not body:
        return ["body is empty"]
    violations = []
    for line in body.splitlines():
        if re.match(r"^#\s", line):
            violations.append(f"body contains an h1 line (headings start at ##): {line!r}")
        if re.match(r"^(import|export)\s", line):
            violations.append(f"body contains an import/export line: {line!r}")
    if _UNESCAPED_LT_RE.search(body):
        violations.append("body contains an unescaped '<' (escape as '\\<'; covers tags, autolinks, and version comparisons like '<= 2.10.4')")
    if _UNESCAPED_BRACE_RE.search(body):
        violations.append("body contains an unescaped brace ('{' or '}' must be escaped in MDX)")
    for url in _ALL_LINK_RE.findall(body):
        if not _is_http_url(url):
            violations.append(f"body link {url!r} is not an http(s) URL")
        elif not _url_in_report(url, source_report):
            violations.append(
                f"body link {url!r} does not appear in the source report (possible fabrication)"
            )
    return violations
