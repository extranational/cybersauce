"""Source identification for enrichment.

Pure functions, no network and no LLM. The job is to decide, from a coverage
article's own markup, which outbound link is the primary document the article
is reporting on.

The signal is relational, never reputational: a source is a link that leaves
the outlet's own site, sits in a sentence that attributes the reporting to
someone, and points at a domain matching an organization the article names.

Aggregators make the same claim in a second shape. They do not attribute; they
append a generated footer — "The post X appeared first on Y" — which names the
original outright. That is admitted too, but only when it points at a path:
a footer linking a bare host is naming a sibling publication, not a document.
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

# Syndication footers. Deliberately NOT folded into _ATTRIBUTION_RE: these are
# not prose that happens to credit someone, they are fixed template strings a
# republishing plugin emits verbatim, and they carry a different claim — "this
# exact article first appeared at that URL" rather than "this reporting is
# based on that document". Three forms cover 912 of the 12,001 corpus items.
#
# "The post" is required rather than matching "appeared first on" bare. A bare
# arm was tried and measured: it admits exactly one extra item on the corpus,
# and its only unique survivors are section index pages (easydmarc.com/blog,
# signmycode.com/resources) rather than articles, because the footers whose
# prefix gets clipped by sentence splitting are the ones naming a bare host,
# which has_path rejects anyway. One index page is not worth an unanchored
# match on a phrase that can occur in ordinary prose.
_SYNDICATION_RE = re.compile(
    r"""
    read\ the\ original\ post\ at
  | originally\ published\ at
  | the\ post\ .{0,2000}?\ appeared\ first\ on
    """,
    re.IGNORECASE | re.VERBOSE | re.DOTALL,
)

_SENTENCE_END_RE = re.compile(r"[.!?](?=\s|$)")


def is_attribution(sentence: str) -> bool:
    """True when the sentence credits reporting to an outside party."""
    return bool(sentence) and bool(_ATTRIBUTION_RE.search(sentence))


def is_syndication(sentence: str) -> bool:
    """True when the sentence is a republication footer naming the original."""
    return bool(sentence) and bool(_SYNDICATION_RE.search(sentence))


def has_path(url: str) -> bool:
    """True when the URL addresses a document rather than a bare host.

    The precision gate for syndication, and the whole reason it can be admitted
    at all. A footer that links a path is naming the original post; a footer
    that links a bare host is naming a *brand*, and the brand is usually a
    sibling publication rather than a source — fedscoop, statescoop and
    defensescoop all footer as "appeared first on CyberScoop" and yield a naked
    cyberscoop.com, which same_site() cannot catch because the registrable
    domains genuinely differ.

    Measured 2026-08-31 over the corpus: of 136 off-host syndication links, the
    114 carrying a path are all real articles and the 22 without one are all
    homepages — the 5 scoop-network siblings, 16 Security Boulevard vendor
    homepages of identical shape, and one malformed href. No exceptions in
    either direction, which is why depth is the whole rule and no
    network-sibling table is needed.
    """
    parsed = urlparse(url)
    return bool(parsed.netloc) and any(seg for seg in parsed.path.split("/"))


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


# Known-equivalent URL forms, as an IDENTITY table rather than a rewrite.
# rewrite_url changes what we publish; this only answers whether two URLs are
# the same thing, so adding an equivalence here can never change a published
# URL. arXiv is the first entry because it shipped the bug: story
# llm-agent-context-exfiltration published arxiv.org/html/2608.27800v1 as
# Coverage and doi.org/10.48550/arxiv.2608.27800 as Source -- one paper, two
# registrable domains, so same_site() had nothing to compare.
# Both arms are anchored at BOTH ends of the id. Without a right boundary a
# 6-digit id -- arXiv's stated expansion -- would prefix-match a 5-digit one
# and collapse two distinct papers, which here means rejecting a legitimate
# source as its own coverage. registrable() lowercases the host but not the
# path, so the path arm needs IGNORECASE as much as the DOI arm does.
_ARXIV_TAIL = r"(?:v\d+)?(?:\.pdf)?(?:$|[/?#])"
_ARXIV_PATH_RE = re.compile(
    rf"^/(?:abs|html|pdf)/(\d{{4}}\.\d{{4,5}}){_ARXIV_TAIL}", re.IGNORECASE)
_ARXIV_DOI_RE = re.compile(
    rf"^/10\.48550/arxiv\.(\d{{4}}\.\d{{4,5}}){_ARXIV_TAIL}", re.IGNORECASE)


def document_id(url: str) -> str:
    """Canonical identity for URL forms known to denote ONE document.

    Returns '' when no rule applies, which is the common case; callers must
    treat '' as "unknown", never as a value that can match another ''.
    """
    path = urlparse(url).path
    host = registrable(url)
    if host == "arxiv.org":
        match = _ARXIV_PATH_RE.match(path)
        if match:
            return f"arxiv:{match.group(1)}"
    elif host == "doi.org":
        match = _ARXIV_DOI_RE.match(path)
        if match:
            return f"arxiv:{match.group(1)}"
    return ""


def same_document(a: str, b: str) -> bool:
    """True when two URLs are known forms of the same document.

    Unknown forms never match, including two unknowns: an empty id means "no
    rule", not "no document".
    """
    ida = document_id(a)
    return bool(ida) and ida == document_id(b)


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
    """One outbound anchor recovered from a fetched page.

    `page_sentences` is every sentence of the page the anchor came from, in
    document order — the same tuple object shared by every link on that page,
    so carrying it costs one reference each. R5 needs it: the organization a
    link belongs to is often named in a sentence that carries no link at all,
    and such a sentence is otherwise invisible here. Defaults empty, which
    degrades to the pre-R5 behaviour of reading only the link's own sentence.
    """
    url: str
    anchor: str
    sentence: str
    page_sentences: tuple[str, ...] = ()


@dataclass
class SourceCandidate:
    url: str
    anchor: str
    sentence: str
    entity: str
    corroborated: bool
    domain_match: bool = False
    kind: str = "attribution"   # or "syndication"
    # The page whose markup yielded this candidate. The 2026-08-03 spec is
    # written in the frame of ONE article and its own citations ("the article
    # names its own source"); without this field that frame is inexpressible
    # downstream, because enrichment pools candidates from every page it reads
    # and, until now, kept no record of which page produced which candidate.
    # Defaults empty so a hand-built candidate is simply unattributed.
    origin: str = ""
    # WHICH READ of `origin` produced this: "page" for a live fetch, "feed"
    # for the row's stored raw_html. One article read twice yields candidates
    # sharing an origin but differing here, and the two are not competing
    # citations -- see enrich._deterministic_source. Set by the caller that
    # knows the channel (enrich._feed_attributions); sourcing itself only ever
    # parses markup and cannot tell where the bytes came from.
    channel: str = "page"


def _page_organizations(sentences: tuple[str, ...]) -> list[str]:
    """Every organization-shaped name on a page, in document order, deduped.

    R5: "the link may sit in any sentence mentioning [the entity], not the
    first. In the SecurityWeek article Claroty is named in five sentences and
    only the fifth carries the href." Reading only the link's own sentence
    means a source named upstream of its own href never corroborates and can
    never be the deterministic pick.

    Only the DOMAIN arm of corroboration consumes this — see source_candidates.
    Widening the loose path arm to the whole page was tried and measured: it
    produced two false positives on the corpus and no true ones. The bare token
    "Security", lifted from an unrelated sentence, path-matched
    darkreading.com/identity-access-management-security/..., and "WordPress"
    path-matched a slcyber.io research post. Both would have reached the model
    labelled as the organization behind the link. A name has to own the domain
    to be trusted across a distance.
    """
    names: list[str] = []
    seen: set[str] = set()
    for sentence in sentences:
        for name in entities(sentence):
            if name not in seen:
                seen.add(name)
                names.append(name)
    return names


def source_candidates(article_url: str, links: list[PageLink]) -> list[SourceCandidate]:
    """Links from an article that plausibly point at the document it reports on.

    Three deterministic gates, in order:
      1. off-host — kills related-articles, nav, footer, and the outlet's own
         cross-promotion, which is attribution-shaped often enough to matter
      2. cited — the containing sentence either credits an outside party
         (attribution) or declares the article a republication of the link
         (syndication, which additionally must point at a path, not a bare host)
      3. corroborated — an organization named anywhere on the page matches the URL

    Gate 3 ranks rather than excludes: corroboration is evidence about which
    candidate is best, not a condition of being one, so an uncorroborated
    attributed link is still worth showing the model.

    Ranking within gate 3 puts a domain match above a path-only match, because
    an organization's own domain is far better evidence than its name turning
    up in someone else's URL slug. Syndication candidates take no ranking and no
    trust privilege: a footer is a strong claim, yet it is the same *sort* of
    claim the entity rule already scores, and letting it jump the queue would
    change which candidate the R6 deterministic fallback reaches first. `kind`
    records which gate admitted a candidate, for measurement and tests; nothing
    in the pipeline reads it yet, and surfacing it to the model would be a
    change to the enrich prompt.

    Gate 2's off-host test is what makes syndication safe to admit at all: 776
    of the 912 corpus items carrying a footer phrase are outlets footering
    themselves (SecurityWeek, Microsoft, Unit 42, Check Point, Imperva) and
    never survive gate 1.
    """
    out: list[SourceCandidate] = []
    seen: set[str] = set()
    page_names: dict[tuple[str, ...], list[str]] = {}
    for link in links:
        if not link.url or same_site(article_url, link.url):
            continue
        syndicated = is_syndication(link.sentence) and has_path(link.url)
        if not (is_attribution(link.sentence) or syndicated):
            continue
        if link.url in seen:
            continue
        seen.add(link.url)
        entity, corroborated, domain_match = "", False, False
        # The link's own sentence gets both arms. A name in the URL's path is
        # weak evidence, but it is evidence about *this* sentence.
        for name in entities(link.sentence):
            if corroborates_domain(name, link.url):
                entity, corroborated, domain_match = name, True, True
                break
            if corroborates(name, link.url) and not corroborated:
                entity, corroborated = name, True  # keep looking for a domain hit
        # R5: then the rest of the page, domain arm only. A domain hit found at
        # a distance still outranks a path hit found in the sentence itself.
        if not domain_match and link.page_sentences:
            if link.page_sentences not in page_names:
                page_names[link.page_sentences] = _page_organizations(link.page_sentences)
            for name in page_names[link.page_sentences]:
                if corroborates_domain(name, link.url):
                    entity, corroborated, domain_match = name, True, True
                    break
        out.append(SourceCandidate(url=link.url, anchor=link.anchor,
                                   sentence=link.sentence, entity=entity,
                                   corroborated=corroborated,
                                   domain_match=domain_match,
                                   kind="syndication" if syndicated else "attribution",
                                   origin=article_url))
    # domain match, then any corroboration, then the rest — stable within ties
    out.sort(key=lambda c: (not c.domain_match, not c.corroborated))
    return out
