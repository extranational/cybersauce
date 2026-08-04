"""Source identification for enrichment.

Pure functions, no network and no LLM. The job is to decide, from a coverage
article's own markup, which outbound link is the primary document the article
is reporting on.

The signal is relational, never reputational: a source is a link that leaves
the outlet's own site, sits in a sentence that attributes the reporting to
someone, and points at a domain matching the organization the article names.
Domain allowlists were tried and rejected — a primary source lives anywhere
(web-assets.claroty.com, jesta.ai), and cisa.gov is simultaneously one of our
configured news feeds and a legitimate primary source.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

# Multi-part public suffixes common enough to matter here. Not exhaustive: a
# full PSL would mean a new dependency for a marginal gain, and a miss only
# makes same_site() stricter (two unrelated sites look different), never looser.
_MULTI_TLD = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "co.za", "com.br", "co.in",
}


def registrable(url: str) -> str:
    """Registrable domain of a URL, or '' when it has no host."""
    host = urlparse(url).netloc.lower().split(":")[0]
    if not host:
        return ""
    labels = host.split(".")
    if len(labels) < 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_TLD and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def same_site(a: str, b: str) -> bool:
    """True when both URLs share a registrable domain."""
    ra, rb = registrable(a), registrable(b)
    return bool(ra) and ra == rb


# Attribution constructions, all observed in real coverage. Kept deliberately
# broad — this is a recall filter; the off-host test and entity corroboration
# supply the precision, and the LLM makes the final call.
_ATTRIBUTION_RE = re.compile(
    r"""
    according\ to
  | said\ in\ a\ (?:report|blog\ post|statement|post)
  | (?:shared|provided)\ with
  | [’']s\ (?:report|research|analysis|advisory|blog\ post|write-up)\b
  | (?:analysts|researchers|engineers)\ at\b
  | (?:published|disclosed|detailed|documented|reported)\ (?:today|yesterday|this\ week|by|in)\b
  | wrote\ in\ a\b
  | in\ (?:a|its|their)\ (?:new\ )?(?:report|advisory|analysis|write-up|blog\ post)\b
    """,
    re.IGNORECASE | re.VERBOSE,
)

_SENTENCE_END_RE = re.compile(r"[.!?](?=\s|$)")


def is_attribution(sentence: str) -> bool:
    """True when the sentence credits reporting to an outside party."""
    return bool(sentence) and bool(_ATTRIBUTION_RE.search(sentence))


def split_sentences(text: str) -> list[tuple[int, int, str]]:
    """(start, end, sentence) spans. Offsets index into `text` unchanged, so a
    link's character offset can be mapped back to its containing sentence."""
    spans: list[tuple[int, int, str]] = []
    start = 0
    for match in _SENTENCE_END_RE.finditer(text):
        end = match.end()
        sentence = text[start:end].strip()
        if sentence:
            offset = start + (len(text[start:end]) - len(text[start:end].lstrip()))
            spans.append((offset, end, sentence))
        start = end
    tail = text[start:].strip()
    if tail:
        offset = start + (len(text[start:]) - len(text[start:].lstrip()))
        spans.append((offset, len(text), tail))
    return spans


# Capitalized runs, e.g. "OpenSource Malware", "Cyber Security News".
_ENTITY_RE = re.compile(r"\b([A-Z][A-Za-z0-9&.-]*(?:\s+[A-Z][A-Za-z0-9&.-]*){0,3})")

# Words that start a sentence or an attribution clause and are never the org.
_ENTITY_STOP = {
    "according", "analysts", "researchers", "engineers", "the", "a", "an",
    "in", "its", "their", "this", "that", "said", "wrote", "published",
    "disclosed", "detailed", "documented", "reported", "new", "it", "he",
    "she", "they", "we", "but", "and", "however", "meanwhile", "later",
    # Month names: capitalized, never the reporting organization, and short
    # enough to hit incidentally in a path ("May" matched
    # oracle.com/security-alerts/cspumay2026.html across the corpus).
    "january", "february", "march", "april", "may", "june", "july",
    "august", "september", "october", "november", "december",
}


def _squash(value: str) -> str:
    """Lowercase alphanumerics only — 'OpenSource Malware' -> 'opensourcemalware'."""
    return re.sub(r"[^a-z0-9]", "", value.lower())


def entities(sentence: str) -> list[str]:
    """Capitalized organization-shaped names in a sentence, in order."""
    out: list[str] = []
    for match in _ENTITY_RE.finditer(sentence):
        name = match.group(1).strip(" .")
        words = [w for w in name.split() if w.lower() not in _ENTITY_STOP]
        if not words:
            continue
        candidate = " ".join(words)
        if len(_squash(candidate)) >= 3 and candidate not in out:
            out.append(candidate)
    return out


def corroborates_domain(entity: str, url: str) -> bool:
    """True when the named organization owns the URL's registrable domain.

    The strong form of corroboration, and the only one trusted without the
    LLM: all four verified corpus examples match this way (Claroty ->
    claroty.com, Jesta -> jesta.ai, OpenSource Malware ->
    opensourcemalware.com, Microsoft -> microsoft.com).
    """
    name = _squash(entity)
    if len(name) < 3:
        return False
    return name in _squash(registrable(url))


def corroborates(entity: str, url: str) -> bool:
    """True when the named organization appears in the URL's domain or path.

    This is what replaces domain tiering: the article names its own source and
    the URL confirms it. Claroty -> claroty.com, Jesta -> jesta.ai,
    OpenSource Malware -> opensourcemalware.com, Volexity -> github.com/volexity.

    The path arm has a measurable false-positive rate — across the corpus it
    matched a vendor's name inside a *competitor's* URL slug
    (TanStack -> openai.com/index/our-response-to-the-tanstack-...). It is
    kept for ranking and for the model's consideration; corroborates_domain
    is what gates any automatic choice.
    """
    name = _squash(entity)
    if len(name) < 3:
        return False
    parsed = urlparse(url)
    domain = _squash(registrable(url))
    path = _squash(parsed.path)
    return name in domain or name in path


_ARXIV_ABS_RE = re.compile(r"^https?://(?:www\.)?arxiv\.org/abs/(?P<id>\d{4}\.\d{4,5})")


def rewrite_url(url: str, page_links: list[str] | None = None) -> str:
    """Per-source canonicalization, applied before a URL is published.

    arXiv: an /abs/ landing page is a stub. The readable artifact is the
    "HTML (experimental)" link in the "Access Paper:" section — never the PDF.
    Prefer the versioned link actually present on the page; fall back to v1.
    """
    match = _ARXIV_ABS_RE.match(url)
    if not match:
        return url
    paper_id = match.group("id")
    wanted = re.compile(rf"^https?://(?:www\.)?arxiv\.org/html/{re.escape(paper_id)}v\d+$")
    for link in page_links or []:
        if wanted.match(link):
            return link
    return f"https://arxiv.org/html/{paper_id}v1"


@dataclass
class PageLink:
    """One outbound anchor recovered from a fetched page."""
    url: str
    anchor: str
    sentence: str


@dataclass
class SourceCandidate:
    url: str
    anchor: str
    sentence: str
    entity: str
    corroborated: bool
    domain_match: bool = False


def source_candidates(article_url: str, links: list[PageLink]) -> list[SourceCandidate]:
    """Links from an article that plausibly point at the document it reports on.

    Three deterministic gates, in order:
      1. off-host — kills related-articles, nav, footer, and the outlet's own
         cross-promotion, which is attribution-shaped often enough to matter
      2. attributed — the containing sentence credits an outside party
      3. corroborated — an organization named in that sentence matches the URL

    Gate 3 ranks rather than excludes: a source can be named in an earlier
    sentence than the one carrying the link, so an uncorroborated attributed
    link is still worth showing the model.

    Ranking within gate 3 puts a domain match above a path-only match, because
    an organization's own domain is far better evidence than its name turning
    up in someone else's URL slug.
    """
    out: list[SourceCandidate] = []
    seen: set[str] = set()
    for link in links:
        if not link.url or same_site(article_url, link.url):
            continue
        if not is_attribution(link.sentence):
            continue
        if link.url in seen:
            continue
        seen.add(link.url)
        entity, corroborated, domain_match = "", False, False
        for name in entities(link.sentence):
            if corroborates_domain(name, link.url):
                entity, corroborated, domain_match = name, True, True
                break
            if corroborates(name, link.url) and not corroborated:
                entity, corroborated = name, True  # keep looking for a domain hit
        out.append(SourceCandidate(url=link.url, anchor=link.anchor,
                                   sentence=link.sentence, entity=entity,
                                   corroborated=corroborated,
                                   domain_match=domain_match))
    # domain match, then any corroboration, then the rest — stable within ties
    out.sort(key=lambda c: (not c.domain_match, not c.corroborated))
    return out
