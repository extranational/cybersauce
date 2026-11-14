"""Deterministically convert a posted Slack mrkdwn report into the MDX digest
body. The frontmatter is produced separately by an LLM
(mdx.generate_frontmatter); rendering the body in code means a long CVE roundup
can never overrun a token budget and truncate. See
docs/superpowers/specs/2026-08-15-mdx-frontmatter-body-split-design.md.

Dependency direction: this module imports from mdx and render; mdx must never
import this module (the worker imports both).
"""
from __future__ import annotations

import re

from cybersauce.pipeline import mdx, render

# --- report frame (dropped) --------------------------------------------------
_DIGEST_HEADER_RE = re.compile(r"^🔐 ")
_MONITORING_RE = re.compile(r"^_Monitoring .*_$")
# A line wholly wrapped in italics is frame/footer, never content.
_ITALIC_ONLY_RE = re.compile(r"^_[^_].*_$")

# --- section header: "<emoji> *TEXT*" (identical to render._HEADER_RE) --------
_SECTION_HEADER_RE = render._HEADER_RE
_SECTION_PARTS_RE = re.compile(r"^(.*?)\*([^*]+)\*\s*$")

# --- one-liner: "• *Label* (N)[ `CVE`] — <url|src>" (render.one_liner) --------
_ONE_LINER_RE = re.compile(r"^• \*(.+?)\* \(\d+\)(?: `[^`]+`)? — (.+)$")

# --- story block -------------------------------------------------------------
# The tier emoji is optional (see mdx._STORY_HEADLINE_RE): the assembly LLM
# can drop it, and a story block must still render as a story, not flat items.
_STORY_HEADLINE_RE = re.compile(
    rf"^(↑ UPDATE \| )?(?:[^\s\d|*]{{1,4}} )?\d+ \| \*(.+?)\*(.*)$"
)
# Invariant: every well-formed story block ends with a trailing "👁 via" line
# (render.story_block always appends one), so matching the bare 📄/📎/👁
# prefix is sufficient to detect the block's links line. Blank lines inside a
# block (e.g. an empty summary) are skipped, never treated as terminators.
_LINKS_LINE_RE = re.compile(r"^(?:📄|📎|👁)")
_SOURCE_URL_RE = re.compile(r"📄 <([^<>\s|]+)\|")
_COVERAGE_URL_RE = re.compile(r"📎 <([^<>\s|]+)\|")

# --- inline conversion -------------------------------------------------------
_LINK_TOKEN_RE = render._REPORT_LINK_RE  # <url> or <url|label>
_BOLD_RE = re.compile(r"\*([^*]+)\*")


def _link_sub(m: re.Match) -> str:
    url, label = m.group(1), m.group(2)
    return f"[{label}]({url})" if label is not None else url


def _convert_inline(text: str) -> str:
    """mrkdwn link tokens + bold -> Markdown, and undo mrkdwn entity escaping.
    Does NOT MDX-escape '<{}': render_body escapes the whole body once."""
    text = _LINK_TOKEN_RE.sub(_link_sub, text)
    text = _BOLD_RE.sub(r"**\1**", text)
    return mdx._unescape_mrkdwn(text)


def _extract_block_urls(links_line: str) -> tuple[str | None, str | None]:
    s = _SOURCE_URL_RE.search(links_line)
    c = _COVERAGE_URL_RE.search(links_line)
    return (s.group(1) if s else None, c.group(1) if c else None)


def _emit_story_block(lines: list[str], i: int, out: list[str]) -> int:
    m = _STORY_HEADLINE_RE.match(lines[i])
    update, headline, trailing = m.group(1), m.group(2), m.group(3)
    i += 1
    body_lines: list[str] = []
    links_line: str | None = None
    while i < len(lines):
        ln = lines[i]
        if _LINKS_LINE_RE.match(ln):
            links_line = ln
            i += 1
            break
        if _SECTION_HEADER_RE.match(ln) or _STORY_HEADLINE_RE.match(ln):
            break  # malformed block: stop before consuming the next unit
        if ln.strip():
            body_lines.append(ln)
        i += 1

    src_url, cov_url = _extract_block_urls(links_line) if links_line else (None, None)
    url = src_url or cov_url
    head = mdx._unescape_mrkdwn(headline)
    prefix = "UPDATE: " if update else ""
    first = f"- {prefix}[{head}]({url})" if url else f"- {prefix}**{head}**"
    if trailing:
        first += trailing  # e.g. " `CVE-2026-1234`"
    out.append(first)
    for b in body_lines:
        if b.startswith("• "):
            out.append("  - " + _convert_inline(b[2:]))
        else:
            out.append(_convert_inline(b))
    if links_line:
        out.append(_convert_inline(links_line))
    return i


def render_body(report: str) -> str:
    lines = report.splitlines()
    out: list[str] = []
    i, n = 0, len(lines)
    while i < n:
        ln = lines[i]
        if not ln.strip():
            i += 1
            continue
        if _DIGEST_HEADER_RE.match(ln) or _MONITORING_RE.match(ln) or _ITALIC_ONLY_RE.match(ln):
            i += 1
            continue
        if _SECTION_HEADER_RE.match(ln):
            hm = _SECTION_PARTS_RE.match(ln)
            out += ["", f"## {hm.group(1).strip()} {hm.group(2).strip()}", ""]
            i += 1
            continue
        if _STORY_HEADLINE_RE.match(ln):
            i = _emit_story_block(lines, i, out)
            out.append("")
            continue
        om = _ONE_LINER_RE.match(ln)
        if om:
            label = mdx._unescape_mrkdwn(om.group(1))
            src = _convert_inline(om.group(2))
            out += [f"- **{label}** — {src}", ""]
            i += 1
            continue
        # Generic single-line item (roundup, rolled-up vendor, source-backfill).
        out += ["- " + _convert_inline(ln), ""]
        i += 1
    body = re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()
    return mdx._escape_body(body)
