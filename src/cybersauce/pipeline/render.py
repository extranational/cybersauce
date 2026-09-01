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


# A '<' or '<=' introducing a version number, e.g. "marimo < 0.23.15",
# "Edgenius versions <3.2.4.1", "Siemens <=V35.015". Requires a digit (after an
# optional 'v') so tags, autolinks, and mrkdwn tokens are never touched.
_VERSION_RANGE_RE = re.compile(r"<(=?)\s*(?=v?\d)", re.IGNORECASE)


def normalize_version_ranges(text: str) -> str:
    """Say version bounds in words instead of operators.

    562 comparisons across the corpus come from CVE descriptions, and every
    one of them has to survive two escaping layers — '&lt;' for Slack, then
    '\\<' for MDX — where the second is done by an LLM that intermittently
    forgets. Words carry the same meaning and pass through both untouched.

    Exclusive '<' reads as "before"; inclusive '<=' as "through", matching how
    advisories phrase an inclusive upper bound. Anything not followed by a
    version number keeps its '<' and is escaped downstream as before.
    """
    return _VERSION_RANGE_RE.sub(
        lambda m: "through " if m.group(1) else "before ", text
    )


def escape_mrkdwn(text: str) -> str:
    """Escape Slack mrkdwn control chars in untrusted-derived text so feed
    content can't inject links (<url|label>), mentions (<!channel>), or other
    special tokens into the digest. '&' first so escaping doesn't double up."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _one_line(text: str) -> str:
    """Collapse all whitespace (incl. newlines) so untrusted text can't
    inject extra digest lines (fake section headers, fake story blocks)."""
    return " ".join(text.split())


def _http_url_ok(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def safe_url(url: str | None) -> str | None:
    """The URL if it's a well-formed absolute http(s) link, else None.
    Whitespace and mrkdwn structural chars (<>|) disqualify it — they would
    break out of the <url|label> token it is about to be placed in."""
    if not url:
        return None
    url = url.strip()
    if any(c.isspace() for c in url) or any(c in url for c in "<>|"):
        return None
    return url if _http_url_ok(url) else None


# Every mrkdwn link token in the assembled report. Legit tokens are built by
# this module and cve.py as <url|label>, and untrusted text has its angle
# brackets escaped upstream — so a token that isn't a clean http(s) link is
# an LLM slip or an injection (<!channel>, <javascript:...|x>).
_REPORT_LINK_RE = re.compile(r"<([^<>\s|]+)(?:\|([^<>]*))?>")


def sanitize_links(report: str) -> str:
    """Final deterministic gate on the assembled report (which passed through
    the assembly LLM): keep <http(s) URL> and <http(s) URL|label> tokens,
    replace anything else with its escaped label text, or drop it when there
    is no label. Never raises — a bad token is neutralized, not fatal."""

    def _sub(m: re.Match) -> str:
        url, label = m.group(1), m.group(2)
        if _http_url_ok(url):
            return m.group(0)
        return escape_mrkdwn(label) if label else ""

    return _REPORT_LINK_RE.sub(_sub, report)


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


def _best_row(cluster: Cluster, enrichment: Enrichment | None = None):
    """Rows arrive earliest-first, so a stable scan gives the spec's
    "tie-break by earliest" for free — never sort.

    SF "Intra-run best-of": "Prefer the row whose article yielded an attributed
    source, tie-break by earliest." That rule was unimplementable while the
    signature was _best_row(cluster): nothing in the arguments knew which
    article yielded the source, because enrichment pooled its candidates across
    every page it read and kept no origin. Enrichment.source_attributed_by is
    that missing fact, and it is None whenever the source came from the
    candidate pool rather than a citation — which is the common case, so this
    degrades to the ordinary rule rather than replacing it.

    The enrichment=None default is what one_liner passes; it has no enrichment
    in hand, and the default preserves the pre-existing rule exactly.

    The comparison is raw string equality, which works because
    enrich._candidate_urls puts row["link"] into the fetch queue verbatim, so
    a candidate's origin is byte-identical to the row link it came from. That
    coupling is load-bearing: a trailing-slash variant anywhere in that path
    costs a match and degrades this to the ordinary rule — a quiet loss of
    preference, never a wrong row.

    One narrow interaction to know about: when the recency gate drops a stale
    coverage but the source survives, source_attributed_by can point at the
    dropped page, and story_block's coverage FALLBACK (which was never gated)
    will then land on it. The hole predates this rule; what changed is that
    the fallback now correlates with the dropped page rather than hitting it
    by chance. Gating the fallback is its own fix.
    """
    attributed = enrichment.source_attributed_by if enrichment else None
    if attributed:
        for row in cluster.rows:
            if row["link"] == attributed:
                return row
    # Prefer a row that actually carries a link — a linkless row yields a
    # story block with nothing to click.
    for row in cluster.rows:
        if row["link"]:
            return row
    return cluster.rows[0]


def via_line(cluster: Cluster) -> str:
    seen: list[str] = []
    # First safe link per source name — the discovering article, made
    # clickable so the fresh source that justified publishing is reachable
    # even when enrichment's chosen Source/Coverage point elsewhere.
    link_for: dict[str, str] = {}
    for row in cluster.rows:
        source = row["source"]
        if source not in seen:
            seen.append(source)
        if source not in link_for:
            safe = safe_url(row["link"])
            if safe:
                link_for[source] = safe
    parts = [
        f"<{link_for[s]}|{s}>" if s in link_for else s for s in seen[:2]
    ]
    shown = ", ".join(parts)
    extra = len(cluster.rows) - len(seen[:2])
    suffix = f" (+{extra})" if extra > 0 else ""
    return f"👁 via {shown}{suffix}"


def story_block(cluster: Cluster, enrichment: Enrichment | None) -> str:
    row = _best_row(cluster, enrichment)
    if enrichment is not None:
        headline = enrichment.headline
        body = [enrichment.tldr, *(f"• {b}" for b in enrichment.bullets)]
        coverage = safe_url(enrichment.best_coverage_url) or safe_url(row["link"])
        original = safe_url(enrichment.original_source_url)
    else:
        headline = sanitize_title(row["title"], row["summary"] or "", row["link"])
        body = [(row["summary"] or "")[:SUMMARY_TRIM]]
        coverage = safe_url(row["link"])
        original = None

    cves = " ".join(f"`{c}`" for c in cluster.cve_ids)
    prefix = "↑ UPDATE | " if cluster.is_update else ""
    headline = escape_mrkdwn(normalize_version_ranges(_one_line(headline)))
    line1 = f"{prefix}{tier_emoji(cluster.impact)} {cluster.impact} | *{headline}*"
    if cves:
        line1 += f" {cves}"

    body = [escape_mrkdwn(normalize_version_ranges(_one_line(b))) for b in body]
    links = []
    # Source first: the primary document is the reason to read the digest
    # rather than the outlet. Coverage is the citation, not the headline act.
    if original:
        links.append(f"📄 <{original}|Source: {_host(original)}>")
    if coverage:
        links.append(f"📎 <{coverage}|Coverage: {_host(coverage)}>")
    links.append(via_line(cluster))
    return "\n".join([line1, *body, " · ".join(links)])


def source_backfill_line(headline: str, url: str) -> str:
    """One line attaching a newly found primary document to a story already
    published. Deliberately not a story block: the reader has seen the summary,
    what they are missing is the source."""
    safe = safe_url(url)
    label = escape_mrkdwn(_one_line(headline))
    return f"📄 Source for *{label}* — <{safe}|{_host(safe)}>" if safe else ""


def one_liner(cluster: Cluster) -> str:
    row = _best_row(cluster)
    cve = f" `{cluster.cve_ids[0]}`" if cluster.cve_ids else ""
    label = escape_mrkdwn(normalize_version_ranges(_one_line(cluster.label)))
    link = safe_url(row["link"])
    via = f"<{link}|{row['source']}>" if link else row["source"]
    return f"• *{label}* ({cluster.impact}){cve} — {via}"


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
