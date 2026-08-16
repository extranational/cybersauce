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
