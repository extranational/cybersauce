"""Generate and validate a Digest Feed MDX digest from the posted Slack report.

The LLM writes frontmatter, including a complete headline within the title
limit; mdx_body renders the body. validate() enforces the authoring
spec strictly before anything is written, because a malformed file blocks the
the site's Cloudflare Pages deploy. URLs are only trusted if they appear in the
source Slack report (anti-fabrication).
"""
from __future__ import annotations

import json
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
# The tier emoji is OPTIONAL: the assembly LLM sits between render and the
# posted report and has been seen dropping it (2026-11-13-2001 digest), which
# must not demote a story block to flat generic items. "N | *" is the anchor.
# The emoji is matched as a short run of non-space/digit/pipe/star characters
# rather than an enumerated set, so a variation-selector variant (U+FE0F after
# 🚨) or a tier emoji added later still parses; ⚠️ is two code points, so a
# single-char class would not do.
_STORY_HEADLINE_RE = re.compile(
    r"^(?:↑ UPDATE \| )?(?:[^\s\d|*]{1,4} )?(\d+) \| \*(.+?)\*", re.M
)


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


# Reasoning budget for the frontmatter call. Its model override may be a
# reasoning model; frontmatter conversion does not need deep reasoning.
REASONING_MAX_TOKENS = 1000
# The frontmatter is a few hundred tokens of content, but its completion
# budget is shared with the reasoning burst (OpenRouter counts reasoning
# tokens inside max_tokens, and glm-5.2 ignores REASONING_MAX_TOKENS — a
# measured draw spent 2971 of 3000 thinking). 3000 leaves room for a normal
# ~600-token frontmatter; generate_frontmatter falls back on the truncation
# that a reasoning-heavy draw can still produce.
FRONTMATTER_MAX_TOKENS = 3000


def _truncated_frontmatter(text: str) -> bool:
    """True when the frontmatter was cut off by max_tokens: it opens with
    '---' but never closes. A reasoning model can burn most of the budget
    thinking and still return NON-empty content, so EmptyResponseError does
    not catch it — and a fresh draw at the same budget often truncates the
    same way, exhausting both of _build_mdx_content's attempts. validate()
    raises 'missing closing frontmatter delimiter' for exactly this shape."""
    body = strip_fences(text).strip()
    if not body.startswith("---\n"):
        return False  # some other defect; let validate() name it precisely
    return body.find("\n---\n", 4) == -1 and not body.endswith("\n---")


def generate_frontmatter(report: str, config: Config, date_iso: str) -> str:
    prompt = build_prompt(load_template(config.root), report, date_iso)
    try:
        text = synthesize(
            prompt,
            config,
            model=config.mdx.get("model"),
            max_tokens=FRONTMATTER_MAX_TOKENS,
            reasoning={"max_tokens": REASONING_MAX_TOKENS},
        )
    except EmptyResponseError as e:
        print(
            f"MDX frontmatter empty, retrying on {config.model}: {e}",
            file=sys.stderr,
        )
        return synthesize(prompt, config, max_tokens=FRONTMATTER_MAX_TOKENS)
    if _truncated_frontmatter(text):
        print(
            f"MDX frontmatter truncated by max_tokens, retrying on {config.model}",
            file=sys.stderr,
        )
        return synthesize(prompt, config, max_tokens=FRONTMATTER_MAX_TOKENS)
    return text


def strip_fences(text: str) -> str:
    """Remove a wrapping ```mdx / ``` fence the model may emit out of habit."""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
    if text.rstrip().endswith("```"):
        text = text.rstrip()[:-3]
    return text.strip()


def _escape_body(body: str) -> str:
    r"""Escape the MDX control characters '<', '{' and '}' as '\<', '\{', '\}'.

    Body only, never frontmatter: '\<' inside a YAML double-quoted scalar is a
    scanner error, and MDX does not parse the frontmatter as MDX anyway.
    """
    body = _UNESCAPED_LT_RE.sub(r"\\<", body)
    return _UNESCAPED_BRACE_RE.sub(lambda m: "\\" + m.group(0), body)


def _title_violations(title: str, source_titles: list[str]) -> list[str]:
    violations = []
    if len(title) > TITLE_MAX:
        violations.append(f"title exceeds {TITLE_MAX} chars; rewrite it as a complete shorter headline")
    if _is_generic_title(title):
        violations.append("title must be the top story's headline, not a generic/timestamped label")
    if "\n" in title or "\r" in title:
        violations.append("title must be a single line")
    if re.search(r"\b(and|or|in|of|the|a|an|to|including|as|with|for|from|by)\W*$", title, re.I):
        violations.append("title ends with an incomplete phrase; rewrite the whole headline")
    # Do not turn '$5 million' into '$5'. A standalone price such as '$5'
    # remains valid when the source does not supply a missing magnitude.
    if re.search(r"[$£€]\d[\d,.]*$", title):
        for source in source_titles:
            if source.casefold().startswith(title.casefold()) and re.match(
                r"\s*(million|billion|trillion|thousand|[mbkt])\b",
                source[len(title):], re.I,
            ):
                violations.append("title cuts off a monetary amount; preserve its magnitude")
                break
    return violations


def _source_titles(front: dict, source_report: str) -> list[str]:
    titles = [_unescape_mrkdwn(h) for _, h in _STORY_HEADLINE_RE.findall(source_report)]
    stories = front.get("top_stories")
    if isinstance(stories, list):
        titles += [s["title"] for s in stories
                   if isinstance(s, dict) and isinstance(s.get("title"), str)]
    return titles


def rewrite_title(text: str, source_report: str, config: Config) -> str:
    """Rewrite an invalid title without clipping it or changing other fields.

    Malformed YAML is left for validate(). Invalid rewrites raise the same
    validation error so the worker's bounded retry applies to them too.
    """
    parts = text.split("\n---", 1)
    if not text.startswith("---\n") or len(parts) != 2:
        return text
    try:
        front = yaml.safe_load(parts[0][4:])
    except yaml.YAMLError:
        return text
    if not isinstance(front, dict):
        return text
    title = front.get("title")
    if not isinstance(title, str) or not title.strip():
        return text
    sources = _source_titles(front, source_report)
    violations = _title_violations(title, sources)
    if not violations:
        return text
    prompt = build_envelope(
        'Rewrite the selected digest headline into a complete, faithful headline '
        f'of at most {TITLE_MAX} characters. Keep the same story and its main news. '
        'Remove secondary details or rephrase; never clip a prefix, end with a '
        'dangling connector, or drop a monetary magnitude. Do not invent facts. '
        'Return ONLY a JSON object with one string field, "title".\n---USER---\n'
        'HEADLINE AND VALIDATION FEEDBACK:\n{candidate}\nSOURCE REPORT:\n{report}',
        {"candidate": json.dumps({"title": title, "problems": violations,
                                  "source_headlines": sources}, ensure_ascii=False),
         "report": source_report},
        untrusted={"candidate", "report"},
    )
    try:
        response = synthesize(
            prompt, config, model=config.mdx.get("model"),
            max_tokens=FRONTMATTER_MAX_TOKENS,
            reasoning={"max_tokens": REASONING_MAX_TOKENS},
        )
    except EmptyResponseError as e:
        raise MdxValidationError(["title rewrite returned no content"]) from e
    try:
        result = json.loads(strip_fences(response))
    except (ValueError, TypeError) as e:
        raise MdxValidationError(["title rewrite must return a JSON object"]) from e
    if (not isinstance(result, dict) or set(result) != {"title"}
            or not isinstance(result["title"], str) or not result["title"].strip()):
        raise MdxValidationError(["title rewrite must return one non-empty title string"])
    rewritten = result["title"].strip()
    violations = _title_violations(rewritten, sources + [title])
    if violations:
        raise MdxValidationError(violations)
    front["title"] = rewritten
    return "---\n" + yaml.safe_dump(front, sort_keys=False, allow_unicode=True) + "---" + parts[1]


def repair_frontmatter(
    text: str, source_report: str = "", fallback_title: str | None = None
) -> str:
    r"""Deterministic fixes for LLM frontmatter slips that validate() would
    reject: a generic/timestamped title is replaced with top_stories[0]'s title, or the
    highest-impact headline from source_report when top_stories is unusable, or
    the caller-supplied fallback_title as a last resort. That last tier exists
    for a CVE-roundup-only digest: it has no story block to borrow a headline
    from, so the worker passes the top CVE's headline (cve.top_headline) here.
    Body escaping now lives in mdx_body.render_body, so this touches only the
    frontmatter title line. Long titles are kept intact for rewrite_title()."""
    def replace_generic(match: re.Match) -> str:
        title = match.group(2)
        if _is_generic_title(title):
            top_story = _TOP_STORY_TITLE_RE.search(text)
            if top_story:
                title = top_story.group(1)
            else:
                title = _best_report_headline(source_report) or fallback_title or title
        return f"{match.group(1)}{title}{match.group(3)}"

    return _TITLE_LINE_RE.sub(replace_generic, text, count=1)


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
        else:
            violations.extend(_title_violations(title, _source_titles(front, source_report)))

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
        # Backstop for a story block that fell through render_body's generic
        # branch: a top-level "- • bullet" or "- N | **headline**" item is the
        # signature (flat list, literal bullet glyph, unlinked headline).
        if re.match(r"^- (?:•|\d+ \| \*\*)", line):
            violations.append(f"body has a degraded story block (flat bullet/headline): {line[:80]!r}")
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
