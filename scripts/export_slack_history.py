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
HEADER_RE = re.compile(r"^:closed_lock_with_key:\s*[*_](CyberSauce|CyberSauce) Intel")
CONTINUATION_RE = re.compile(r"^\(\d+/\d+\)\n")
# Section headers: emoji shortcode + fully bold/italic line, e.g.
# ":rotating_light: *ACTIVE EXPLOITS &amp; INCIDENTS*  "
SECTION_HEADER_RE = re.compile(r"^\s*:([a-z0-9_+'-]+):\s*[*_]([^*_].*?)[*_]\s*$")
DROP_LINE_RES = [
    re.compile(r"^_Monitoring .*_\s*$"),
    re.compile(r"^_Sources: .*_\s*$"),
    re.compile(r".*Next update in ~.*"),
    re.compile(r"^-{3,}\s*$"),  # decorative separators in some reports
]

EMOJI = {
    "closed_lock_with_key": "🔐",
    "rotating_light": "🚨",
    "unlock": "🔓",
    "sleuth_or_spy": "🕵️",
    "clipboard": "📋",
    "newspaper": "📰",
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


def _history_page(client: WebClient, channel: str, cursor: str | None):
    """One page; small limit and retries because large responses can be
    truncated mid-read (http.client.IncompleteRead)."""
    import http.client
    import time

    for attempt in range(3):
        try:
            return client.conversations_history(channel=channel, limit=25, cursor=cursor)
        except http.client.IncompleteRead:
            if attempt == 2:
                raise
            time.sleep(1 + attempt)


def fetch_messages(client: WebClient, channel: str) -> list[dict]:
    """All channel messages, oldest first."""
    messages: list[dict] = []
    cursor: str | None = None
    while True:
        try:
            resp = _history_page(client, channel, cursor)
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
        messages.extend(resp["messages"])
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
    # Drop no-content reports ("No new intelligence...", NO_RELEVANT_ITEMS):
    # every real report contains at least one link.
    return [
        r
        for r in reports
        if "NO_RELEVANT_ITEMS" not in r.text and "<http" in r.text
    ]


LINK_LABEL_RE = re.compile(r"<(https?://[^>|]+)\|([^>]*)>")
LINK_BARE_RE = re.compile(r"<(https?://[^>|]+)>")
BOLD_RE = re.compile(r"(?<!\*)\*([^*\n]+)\*(?!\*)")
STRIKE_RE = re.compile(r"(?<!~)~([^~\n]+)~(?!~)")
BULLET_RE = re.compile(r"^(\s*)•\s*")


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
    line = unescape_entities(line)
    m = SECTION_HEADER_RE.match(line)
    if m:
        emoji = EMOJI.get(m.group(1), "")
        return f"## {emoji} {m.group(2).strip()}".replace("##  ", "## ")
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
            first_section = SECTION_HEADER_RE.match(unescape_entities(raw)).group(2).strip()
        lines_out.append(line)
    body = "\n".join(lines_out).strip("\n")
    body = re.sub(r"\n{3,}", "\n\n", body)
    return body + "\n", first_section


MD_STRIP_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)|[*_`~\\]")


def make_excerpt(body: str) -> str:
    for line in body.split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        plain = MD_STRIP_RE.sub(lambda m: m.group(1) or "", line).lstrip("- ").strip()
        if plain:
            return plain[:157] + "..." if len(plain) > 160 else plain
    return "CyberSauce intel digest."


def yaml_quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_mdx(report: Report) -> tuple[str, str]:
    """Returns (filename, file content)."""
    dt = datetime.fromtimestamp(report.ts, tz=timezone.utc)
    filename = dt.strftime("%Y-%m-%d-%H%M") + ".mdx"
    body, first_section = convert_body(report.text)
    category = CATEGORY_MAP.get(first_section or "", FALLBACK_CATEGORY)
    # Placeholder title/top_category only — the authoring spec wants the top
    # story's headline as the title plus a curated top_stories list, which
    # requires editorial judgment after export.
    title = f"Digest Feed — {dt.strftime('%B')} {dt.day}, {dt.year} {dt.strftime('%H:%M')} UTC"
    frontmatter = "\n".join(
        [
            "---",
            f"title: {yaml_quote(title)}",
            f"excerpt: {yaml_quote(make_excerpt(body))}",
            f'date: "{dt.strftime("%Y-%m-%dT%H:%M:%SZ")}"',
            f"top_category: {yaml_quote(category)}",
            "---",
        ]
    )
    return filename, f"{frontmatter}\n\n{body}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", help="Channel ID (default: config.yaml slack_channel)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help=f"Output dir (default: {DEFAULT_OUT})")
    parser.add_argument("--dry-run", action="store_true", help="List what would be written, write nothing")
    parser.add_argument("--force", action="store_true", help="Overwrite existing files")
    args = parser.parse_args()

    load_dotenv(REPO_ROOT / ".env")
    token = os.environ.get("SLACK_BOT_TOKEN")
    if not token:
        sys.exit("SLACK_BOT_TOKEN not set (expected in .env)")

    channel = args.channel
    if not channel:
        config = yaml.safe_load((REPO_ROOT / "config.yaml").read_text(encoding="utf-8"))
        channel = config["slack_channel"]

    messages = fetch_messages(WebClient(token=token), channel)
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
