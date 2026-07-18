"""Deterministic digest building blocks: the standardized story block
(spec §6), roundup one-liners, and post-LLM placeholder stripping. Rendering
lives in code so the format is testable and the LLM cannot drift it."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from cybersauce.pipeline.enrich import Enrichment
from cybersauce.pipeline.triage import Cluster, sanitize_title

SUMMARY_TRIM = 300

# identical to slack._HEADER_RE — a short emoji prefix then a fully bold line
_HEADER_RE = re.compile(r"^\W{0,4}\*[^*]+\*\s*$")
_PLACEHOLDER_RE = re.compile(
    r"(?i)\b(no (significant|new|notable)|nothing to report)\b"
)
_SECTION_TAG_RE = re.compile(r"^\[section: [^\]\n]+\]( |\n|$)", re.M)

# Section routing tags the worker prefixes onto blocks/one-liners so the
# assembly LLM knows where each belongs; strip_section_tags removes any the
# LLM leaks into its output. "cve" is absent by design: CVE items live in the
# code-built roundup, never as tagged blocks.
SECTION_FOR_KIND = {
    "exploit-activity": "ACTIVE EXPLOITATION",
    "breach": "BREACHES & INCIDENTS",
    "research": "RESEARCH & DEEP DIVES",
    "advisory": "ADVISORIES",
}


def section_tag(kind: str, low_coverage: bool) -> str:
    if low_coverage:
        return "[section: UNDER-REPORTED]"
    return f"[section: {SECTION_FOR_KIND.get(kind, 'RESEARCH & DEEP DIVES')}]"


def strip_section_tags(text: str) -> str:
    """Remove routing tags the assembly LLM echoed back: standalone tag lines
    vanish entirely; inline tags lose the tag and its trailing space."""
    return _SECTION_TAG_RE.sub(lambda m: "" if m.group(1) != " " else "", text)


def tier_emoji(impact: int) -> str:
    if impact >= 9:
        return "🔥"
    if impact >= 7:
        return "🚨"
    if impact >= 5:
        return "⚠️"
    return "📌"


def _host(url: str) -> str:
    return urlparse(url).netloc.removeprefix("www.")


def _best_row(cluster: Cluster):
    return cluster.rows[0]


def via_line(cluster: Cluster) -> str:
    seen: list[str] = []
    for row in cluster.rows:
        if row["source"] not in seen:
            seen.append(row["source"])
    shown = ", ".join(seen[:2])
    extra = len(cluster.rows) - len(seen[:2])
    suffix = f" (+{extra})" if extra > 0 else ""
    return f"👁 via {shown}{suffix}"


def story_block(cluster: Cluster, enrichment: Enrichment | None) -> str:
    row = _best_row(cluster)
    if enrichment is not None:
        headline = enrichment.headline
        body = [enrichment.tldr, *(f"• {b}" for b in enrichment.bullets)]
        coverage = enrichment.best_coverage_url or row["link"]
        original = enrichment.original_source_url
    else:
        headline = sanitize_title(row["title"], row["summary"] or "", row["link"])
        body = [(row["summary"] or "")[:SUMMARY_TRIM]]
        coverage = row["link"]
        original = None

    cves = " ".join(f"`{c}`" for c in cluster.cve_ids)
    prefix = "↑ UPDATE | " if cluster.is_update else ""
    line1 = f"{prefix}{tier_emoji(cluster.impact)} {cluster.impact} | *{headline}*"
    if cves:
        line1 += f" {cves}"

    links = [f"📎 <{coverage}|Coverage: {_host(coverage)}>"]
    if original:
        links.append(f"📄 <{original}|Original: {_host(original)}>")
    links.append(via_line(cluster))
    return "\n".join([line1, *body, " · ".join(links)])


def one_liner(cluster: Cluster) -> str:
    row = _best_row(cluster)
    cve = f" `{cluster.cve_ids[0]}`" if cluster.cve_ids else ""
    return f"• *{cluster.label}* ({cluster.impact}){cve} — <{row['link']}|{row['source']}>"


def strip_placeholder_sections(report: str) -> str:
    """Drop sections whose body is empty or placeholder text; '' when nothing
    substantive remains. The first line (digest header) and _italic_ footer
    lines are kept only if any section survives."""
    lines = report.split("\n")
    preamble: list[str] = []
    sections: list[tuple[str, list[str]]] = []
    current: tuple[str, list[str]] | None = None
    for line in lines:
        if _HEADER_RE.match(line):
            current = (line, [])
            sections.append(current)
        elif current is None:
            preamble.append(line)
        else:
            current[1].append(line)

    kept: list[str] = []
    for header, body in sections:
        body_text = "\n".join(body).strip()
        if not body_text or body_text == "(none)" or _PLACEHOLDER_RE.search(body_text):
            continue
        kept.extend([header, *body])
    if not kept:
        return ""
    return "\n".join([*preamble, *kept]).strip()
