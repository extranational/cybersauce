# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "slack-sdk>=3.27",
#     "python-dotenv>=1.0",
#     "pyyaml>=6",
# ]
# ///
"""One-time export: CyberSauce Slack reports -> digests MDX seed files.

Fetches the full history of the CyberSauce Slack channel, re-joins chunked
reports, converts Slack mrkdwn to standard Markdown, and writes one MDX file
per report to the site content directory, following
the site's authoring spec.

Usage:
    uv run scripts/export_slack_history.py --dry-run
    uv run scripts/export_slack_history.py
    uv run scripts/export_slack_history.py --out ../site/content/digests --force
    uv run scripts/export_slack_history.py --since 2026-07-01T00:00:00Z
    uv run scripts/export_slack_history.py --between 2026-07-01T00:00:00Z 2026-07-08T00:00:00Z

Requires SLACK_BOT_TOKEN in .env with the channels:history scope
(groups:history if the channel is private).
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml
from dotenv import load_dotenv
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT.parent / "site" / "content" / "digests"

# Both report eras: CyberSauce (bot, bold header) and the earlier
# Manus CyberSauce (user-posted, italic header). Slack stores emoji as
# shortcodes (:closed_lock_with_key:), not literal characters.
HEADER_RE = re.compile(
    r"^(?::closed_lock_with_key:|🔐)\s*[*_](CyberSauce|CyberSauce) Intel"
)
CONTINUATION_RE = re.compile(r"^\(\d+/\d+\)\n")
# Section headers: emoji shortcode + fully bold/italic line, e.g.
# ":rotating_light: *ACTIVE EXPLOITS &amp; INCIDENTS*  "
SECTION_HEADER_RE = re.compile(r"^\s*:([a-z0-9_+'-]+):\s*[*_]([^*_].*?)[*_]\s*$")
UNICODE_SECTION_HEADER_RE = re.compile(
    r"^\s*(?P<emoji>\S+)\s+[*_](?P<title>[^*_].*?)[*_]\s*$"
)
DROP_LINE_RES = [
    re.compile(r"^_Monitoring .*_\s*$"),
    re.compile(r"^_Sources: .*_\s*$"),
    re.compile(r".*Next update in ~.*"),
    re.compile(r"^-{3,}\s*$"),  # decorative separators in some reports
]

EMOJI = {
    "closed_lock_with_key": "🔐",
    "rotating_light": "🚨",
    "boom": "💥",
    "collision": "💥",
    "unlock": "🔓",
    "sleuth_or_spy": "🕵️",
    "detective": "🕵️",
    "male-detective": "🕵️",
    "clipboard": "📋",
    "newspaper": "📰",
    "fire": "🔥",
    "pushpin": "📌",
    "page_facing_up": "📄",
    "paperclip": "📎",
    "rocket": "🚀",
    "briefcase": "💼",
    "mag": "🔍",
    "stopwatch": "⏱",
    "compass": "🧭",
    "warning": "⚠️",
    "shield": "🛡️",
    "wave": "👋",
}
SHORTCODE_RE = re.compile(r":([a-z0-9_+'-]+):")

# Report section names -> site category registry keys
# (src/content/digests-categories.ts).
CATEGORY_MAP = {
    # Current report sections.
    "ACTIVE EXPLOITATION": "Active Exploits & Incidents",
    "BREACHES & INCIDENTS": "Active Exploits & Incidents",
    "CVEs & KEV": "Vulnerabilities & CVEs",
    "RESEARCH & DEEP DIVES": "Threat Research & Deep Dives",
    "ADVISORIES": "Vendor Bulletins & Advisories",
    "UNDER-REPORTED": "Lesser-Known / Under-Reported",
    # Legacy report sections.
    "ACTIVE EXPLOITS & INCIDENTS": "Active Exploits & Incidents",
    "VULNERABILITIES & CVEs": "Vulnerabilities & CVEs",
    "THREAT RESEARCH & DEEP DIVES": "Threat Research & Deep Dives",
    "VENDOR BULLETINS & ADVISORIES": "Vendor Bulletins & Advisories",
    "LESSER-KNOWN / UNDER-REPORTED": "Lesser-Known / Under-Reported",
}
FALLBACK_CATEGORY = "Vulnerabilities & CVEs"


@dataclass
class Report:
    ts: float
    chunks: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "\n".join(self.chunks)


def _history_page(
    client: WebClient,
    channel: str,
    cursor: str | None,
    oldest: float | None,
    latest: float | None,
):
    """One page; small limit and retries because large responses can be
    truncated mid-read (http.client.IncompleteRead)."""
    import http.client
    import time

    kwargs = {"channel": channel, "limit": 25, "cursor": cursor}
    if oldest is not None:
        kwargs["oldest"] = f"{oldest:.6f}"
    if latest is not None:
        kwargs["latest"] = f"{latest:.6f}"
    for attempt in range(3):
        try:
            return client.conversations_history(**kwargs)
        except http.client.IncompleteRead:
            if attempt == 2:
                raise
            time.sleep(1 + attempt)


def parse_datetime(value: str, flag: str) -> float:
    """Parse an ISO 8601 date/time (e.g. '2026-07-01' or
    '2026-07-01T14:00:00Z') into a UTC Unix timestamp. Naive values are
    assumed to already be UTC."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        sys.exit(f"{flag} value {value!r} is not a valid ISO 8601 date/time")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def fetch_messages(
    client: WebClient,
    channel: str,
    since_ts: float | None = None,
    until_ts: float | None = None,
) -> list[dict]:
    """Channel messages, oldest first. Slack returns pages newest-first and
    paginates backwards in time, so we ask the API to bound results
    server-side (`oldest`/`latest`) and also stop paging as soon as a message
    older than since_ts is seen, rather than walking the full history."""
    messages: list[dict] = []
    cursor: str | None = None
    while True:
        try:
            resp = _history_page(client, channel, cursor, since_ts, until_ts)
        except SlackApiError as e:
            err = e.response["error"]
            if err == "missing_scope":
                sys.exit(
                    "Token lacks channels:history (or groups:history). Add the "
                    "scope at api.slack.com/apps and reinstall the app."
                )
            if err == "not_in_channel":
                sys.exit("Bot is not a member of the channel; /invite it first.")
            sys.exit(f"Slack API error: {err}")
        page = resp["messages"]
        if since_ts is not None:
            hit_cutoff = False
            for msg in page:
                if float(msg["ts"]) < since_ts:
                    hit_cutoff = True
                    break
                if until_ts is None or float(msg["ts"]) <= until_ts:
                    messages.append(msg)
            if hit_cutoff:
                break
        elif until_ts is not None:
            messages.extend(msg for msg in page if float(msg["ts"]) <= until_ts)
        else:
            messages.extend(page)
        cursor = resp.get("response_metadata", {}).get("next_cursor")
        if not cursor:
            break
    messages.sort(key=lambda m: float(m["ts"]))
    return messages


def group_reports(messages: list[dict]) -> list[Report]:
    """Intel-header message starts a report, (n/m) chunks append.

    Matches on the report header rather than bot_id because the earlier
    CyberSauce reports were posted from a user account via Manus."""
    reports: list[Report] = []
    current: Report | None = None
    for msg in messages:
        text = msg.get("text", "")
        if HEADER_RE.match(text):
            current = Report(ts=float(msg["ts"]))
            reports.append(current)
            current.chunks.append(text)
        elif CONTINUATION_RE.match(text) and current is not None:
            current.chunks.append(CONTINUATION_RE.sub("", text, count=1))
        else:
            current = None  # any unrelated message breaks an open report
    # Drop no-content reports ("No new intelligence...", NO_RELEVANT_ITEMS): a
    # real report has at least one link OR a CVE id. The id check keeps a
    # CVE-only digest whose CVEs happened to have no links (code-form ids),
    # while still dropping the legacy collapsed "Other: N CVEs" rollup, which
    # has neither and cannot be reconstructed anyway.
    return [
        r
        for r in reports
        if "NO_RELEVANT_ITEMS" not in r.text
        and ("<http" in r.text or CVE_ID_RE.search(r.text))
    ]


LINK_LABEL_RE = re.compile(r"<(https?://[^>|]+)\|([^>]*)>")
LINK_BARE_RE = re.compile(r"<(https?://[^>|]+)>")
# Any other Slack angle-bracket syntax left over (<@U123>, <#C123|general>,
# <mailto:a@b|a@b>) — drop the brackets so no raw '<' survives into MDX,
# which the build treats as JSX/an autolink.
OTHER_ANGLE_RE = re.compile(r"<([^<>]+)>")
BOLD_RE = re.compile(r"(?<!\*)\*([^*\n]+)\*(?!\*)")
STRIKE_RE = re.compile(r"(?<!~)~([^~\n]+)~(?!~)")
BULLET_RE = re.compile(r"^(\s*)•\s*")
# A converted list item: "- [Title](url) ..." (source label / summary may follow).
ITEM_RE = re.compile(r"^- \[(?P<title>[^\]]+)\]\((?P<url>[^)]+)\)")
# Current story blocks begin with a ranked headline.  The warning glyph may
# include U+FE0F (emoji presentation), so it cannot safely live in a character
# class with the other tier glyphs.
STORY_ITEM_RE = re.compile(
    r"^(?:↑ UPDATE \| )?(?:🔥|🚨|⚠️?|📌)\s+"
    r"(?P<impact>\d+)\s+\|\s+\*\*(?P<title>.+?)\*\*(?:\s+.*)?$"
)
SOURCE_URL_RE = re.compile(r"📄\s+\[[^\]]+\]\((?P<url>https?://[^)]+)\)")
COVERAGE_URL_RE = re.compile(r"📎\s+\[[^\]]+\]\((?P<url>https?://[^)]+)\)")
# A converted CVE roundup line (cve.build_roundup): "<id> — [Vendor Product — ]
# CVSS x[ — title][ [KEV]]", where <id> is either a link "[CVE-…](url)" or, when
# the CVE had no link, code form "`CVE-…`". These are the only items in a
# CVE-only digest, which has no ranked story block.
ROUNDUP_ITEM_RE = re.compile(
    r"^(?:\[(?P<lid>CVE-\d{4}-\d+)\]\((?P<url>https?://[^)]+)\)|`(?P<cid>CVE-\d{4}-\d+)`)"
    r"\s+—\s+(?P<rest>.+)$"
)
ROUNDUP_CVSS_RE = re.compile(r"^CVSS\s+(\d+(?:\.\d+)?)$")
# Any CVE id anywhere: a digest carrying one is reconstructable even with no
# links; one with neither an id nor a link (an empty report, or the legacy
# collapsed "Other: N CVEs" rollup) is not, and is dropped.
CVE_ID_RE = re.compile(r"CVE-\d{4}-\d+")


def unescape_entities(text: str) -> str:
    """Slack escapes user text's <, >, & as entities. MDX treats raw < and {
    as JSX/expressions, so escape rather than restore them."""
    text = text.replace("&lt;", r"\<").replace("&gt;", r"\>")
    text = text.replace("&amp;", "&")
    return text.replace("{", r"\{").replace("}", r"\}")


def replace_shortcodes(line: str) -> str:
    return SHORTCODE_RE.sub(lambda m: EMOJI.get(m.group(1), m.group(0)), line)


def convert_line(line: str) -> str:
    line = LINK_LABEL_RE.sub(lambda m: f"[{m.group(2)}]({m.group(1)})", line)
    line = LINK_BARE_RE.sub(lambda m: m.group(1), line)
    line = OTHER_ANGLE_RE.sub(lambda m: m.group(1).split("|")[-1], line)
    line = unescape_entities(line)
    m = SECTION_HEADER_RE.match(line)
    if m:
        emoji = EMOJI.get(m.group(1), "")
        return f"## {emoji} {m.group(2).strip()}".replace("##  ", "## ")
    m = UNICODE_SECTION_HEADER_RE.match(line)
    if m:
        return f"## {m.group('emoji')} {m.group('title').strip()}"
    line = replace_shortcodes(line)
    line = BOLD_RE.sub(r"**\1**", line)
    line = STRIKE_RE.sub(r"~~\1~~", line)
    line = BULLET_RE.sub(r"\1- ", line)
    return line


def convert_body(text: str) -> tuple[str, str | None]:
    """mrkdwn -> Markdown body; also returns the first section name found."""
    lines_out: list[str] = []
    first_section: str | None = None
    for raw in text.split("\n"):
        if HEADER_RE.match(raw) or any(p.match(raw) for p in DROP_LINE_RES):
            continue
        line = convert_line(raw)
        if line.startswith("## ") and first_section is None:
            first_section = section_name_from_heading(line)
        lines_out.append(line)
    body = "\n".join(lines_out).strip("\n")
    body = re.sub(r"\n{3,}", "\n\n", body)
    return body + "\n", first_section


MD_STRIP_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)|[*_`~\\]")
TITLE_MAX = 70
EXCERPT_MAX = 160
MAX_TOP_STORIES = 5


def plain_text(s: str) -> str:
    """Strip Markdown formatting/links down to plain prose (for excerpt and
    top_stories[].summary, which the authoring spec requires be plain text)."""
    return MD_STRIP_RE.sub(lambda m: m.group(1) or "", s).strip()


def make_excerpt(body: str) -> str:
    for line in body.split("\n"):
        line = line.strip()
        if not line or line.startswith("#") or STORY_ITEM_RE.match(line):
            continue
        plain = plain_text(line).lstrip("- ").strip()
        if plain:
            return plain[: EXCERPT_MAX - 3] + "..." if len(plain) > EXCERPT_MAX else plain
    return "CyberSauce intel digest."


def fit_title(title: str, max_len: int = TITLE_MAX) -> str:
    """Headline verbatim if it fits; otherwise trim at a word boundary (no
    ellipsis, no mid-word cut) per the authoring spec."""
    title = title.strip()
    if len(title) <= max_len:
        return title
    truncated = title[:max_len].rsplit(" ", 1)[0]
    return truncated.rstrip(" -–—:,") or title[:max_len]


def section_name_from_heading(line: str) -> str | None:
    """Return the registry-mapped section name from a converted MDX h2."""
    if not line.startswith("## "):
        return None
    heading = line[3:].strip()
    for section in CATEGORY_MAP:
        if heading == section or heading.endswith(f" {section}"):
            return section
    return None


def parse_roundup_rest(rest: str) -> tuple[float | None, str]:
    """From a roundup line's tail (``Vendor Product — CVSS 9.9 — Title [KEV]``)
    return ``(cvss, headline)``. The headline prefers the post-CVSS title
    segment, then the pre-CVSS vendor/product — the same precedence as
    cybersauce.pipeline.cve.top_headline."""
    before: list[str] = []
    after: list[str] = []
    score: float | None = None
    seen_cvss = False
    for seg in (s.strip() for s in rest.split(" — ")):
        m = ROUNDUP_CVSS_RE.match(seg)
        if m:
            score, seen_cvss = float(m.group(1)), True
        elif seg.startswith("CVSS"):  # "CVSS —" (unscored)
            seen_cvss = True
        elif not seen_cvss:
            before.append(seg)
        else:
            after.append(seg)
    headline = " ".join(after) or " ".join(before)
    return score, re.sub(r"\s*\[KEV\]\s*$", "", headline).strip()


def parse_items(body: str) -> list[dict]:
    """Extract top-story candidates from a converted report body.

    Current reports use ranked story blocks such as
    ``⚠️ 6 | **Headline**``.  Rank those by their embedded impact score,
    retaining document order for ties, and associate each story with the
    category represented by its section h2.  A CVE-only digest has no story
    block; its roundup lines are ranked by CVSS instead.  Old
    ``- [Title](url)`` reports remain supported as a final fallback.
    """
    scored_items: list[dict] = []
    cve_items: list[dict] = []
    legacy_items: list[dict] = []
    current: dict | None = None
    current_section: str | None = None
    for line in body.split("\n"):
        if line.startswith("## "):
            current_section = section_name_from_heading(line)
            current = None
            continue
        roundup_match = ROUNDUP_ITEM_RE.match(line)
        if roundup_match:
            cvss, headline = parse_roundup_rest(roundup_match.group("rest"))
            cve_id = roundup_match.group("lid") or roundup_match.group("cid")
            cve_items.append({
                "title": headline or cve_id,
                "url": roundup_match.group("url") or "",
                "summary": "",
                "category": CATEGORY_MAP.get(current_section or "", FALLBACK_CATEGORY),
                "cvss": cvss,
                "order": len(cve_items),
            })
            current = None  # roundup lines are self-contained
            continue
        story_match = STORY_ITEM_RE.match(line)
        if story_match:
            current = {
                "title": story_match.group("title").strip(),
                "url": "",
                "summary": "",
                "category": CATEGORY_MAP.get(current_section or "", FALLBACK_CATEGORY),
                "impact": int(story_match.group("impact")),
                "order": len(scored_items),
                "source_url": "",
                "coverage_url": "",
            }
            scored_items.append(current)
            continue
        m = ITEM_RE.match(line)
        if m:
            current = {
                "title": m.group("title").strip(),
                "url": m.group("url").strip(),
                "summary": "",
                "category": CATEGORY_MAP.get(current_section or "", FALLBACK_CATEGORY),
            }
            legacy_items.append(current)
            continue
        if not line.strip():
            current = None
            continue
        if current is not None:
            source = SOURCE_URL_RE.search(line)
            coverage = COVERAGE_URL_RE.search(line)
            if "source_url" in current:
                if source:
                    current["source_url"] = source.group("url")
                if coverage:
                    current["coverage_url"] = coverage.group("url")
            if (
                not current["summary"]
                and not source
                and not coverage
                and not line.lstrip().startswith(("- ", "📄", "📎", "👁"))
            ):
                current["summary"] = line.strip()

    # Priority: ranked story blocks, else the CVE roundup (CVE-only digest),
    # else legacy "- [Title](url)" items.
    if scored_items:
        scored_items.sort(key=lambda item: (-item["impact"], item["order"]))
        for item in scored_items:
            source_url = item.pop("source_url")
            coverage_url = item.pop("coverage_url")
            item["url"] = source_url or coverage_url
            item.pop("impact")
            item.pop("order")
        return scored_items
    if cve_items:
        cve_items.sort(
            key=lambda it: (-(it["cvss"] if it["cvss"] is not None else -1), it["order"])
        )
        for it in cve_items:
            it.pop("cvss")
            it.pop("order")
        return cve_items
    return legacy_items


def yaml_quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_mdx(report: Report) -> tuple[str, str]:
    """Returns (filename, file content), following the frontmatter schema and
    validation rules in docs/digest-feed-authoring-spec.md
    (enforced at publish time by cybersauce.pipeline.mdx.validate)."""
    dt = datetime.fromtimestamp(report.ts, tz=timezone.utc)
    filename = dt.strftime("%Y-%m-%d-%H%M") + ".mdx"
    body, first_section = convert_body(report.text)

    items = parse_items(body)
    top_stories = items[:MAX_TOP_STORIES]
    category = (
        top_stories[0]["category"]
        if top_stories
        else CATEGORY_MAP.get(first_section or "", FALLBACK_CATEGORY)
    )
    # title must be the top story's headline verbatim (trimmed to fit), never
    # a generic "CyberSauce Intel — <timestamp>" label.
    title = fit_title(top_stories[0]["title"]) if top_stories else f"CyberSauce Digest — {dt.strftime('%B')} {dt.day}, {dt.year}"

    frontmatter_lines = [
        "---",
        f"title: {yaml_quote(title)}",
        f"excerpt: {yaml_quote(make_excerpt(body))}",
        f'date: "{dt.strftime("%Y-%m-%dT%H:%M:%SZ")}"',
        f"top_category: {yaml_quote(category)}",
    ]
    if top_stories:
        frontmatter_lines.append("top_stories:")
        for story in top_stories:
            frontmatter_lines.append(f'  - title: {yaml_quote(story["title"])}')
            if story["url"]:
                frontmatter_lines.append(f'    url: {yaml_quote(story["url"])}')
            summary = plain_text(story["summary"]) or "See source for details."
            frontmatter_lines.append(f'    summary: {yaml_quote(summary)}')
    frontmatter_lines.append("---")

    frontmatter = "\n".join(frontmatter_lines)
    return filename, f"{frontmatter}\n\n{body}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", help="Channel ID (default: config.yaml slack_channel)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help=f"Output dir (default: {DEFAULT_OUT})")
    parser.add_argument("--dry-run", action="store_true", help="List what would be written, write nothing")
    parser.add_argument("--force", action="store_true", help="Overwrite existing files")
    window = parser.add_mutually_exclusive_group()
    window.add_argument(
        "--since",
        help=(
            "Only export messages newer than this UTC date/time (ISO 8601, "
            "e.g. 2026-07-01 or 2026-07-01T14:00:00Z). Reads from newest and "
            "stops once it reaches an older message."
        ),
    )
    window.add_argument(
        "--between",
        nargs=2,
        metavar=("A", "B"),
        help=(
            "Only export messages between these two UTC date/times (ISO 8601, "
            "same format as --since), in either order. Reads from newest and "
            "stops once it reaches a message older than the earlier one."
        ),
    )
    args = parser.parse_args()
    if args.between:
        a, b = (parse_datetime(v, "--between") for v in args.between)
        since_ts, until_ts = min(a, b), max(a, b)
    else:
        since_ts = parse_datetime(args.since, "--since") if args.since else None
        until_ts = None

    load_dotenv(REPO_ROOT / ".env")
    token = os.environ.get("SLACK_BOT_TOKEN")
    if not token:
        sys.exit("SLACK_BOT_TOKEN not set (expected in .env)")

    channel = args.channel
    if not channel:
        config = yaml.safe_load((REPO_ROOT / "config.yaml").read_text(encoding="utf-8"))
        channel = config["slack_channel"]

    messages = fetch_messages(WebClient(token=token), channel, since_ts=since_ts, until_ts=until_ts)
    reports = group_reports(messages)
    print(f"{len(messages)} messages -> {len(reports)} reports")

    if not args.dry_run:
        args.out.mkdir(parents=True, exist_ok=True)

    written = skipped = 0
    for report in reports:
        filename, content = render_mdx(report)
        dest = args.out / filename
        if args.dry_run:
            print(f"  would write {dest} ({len(content)} chars)")
            continue
        if dest.exists() and not args.force:
            print(f"  SKIP (exists, use --force): {dest}")
            skipped += 1
            continue
        dest.write_text(content, encoding="utf-8", newline="\n")
        print(f"  wrote {dest}")
        written += 1

    if not args.dry_run:
        print(f"Done: {written} written, {skipped} skipped.")


if __name__ == "__main__":
    main()
