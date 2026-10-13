"""Story enrichment: web search, citation-following page fetches, and one LLM
call per publishable story that picks best coverage + original source and
writes the standardized summary. Everything here is best-effort — any failure
degrades to the unenriched fallback; nothing raises out of the stage."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from itertools import zip_longest
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup, NavigableString

from cybersauce.models import Config
from cybersauce.pipeline import sourcing, websearch
from cybersauce.pipeline.synthesize import synthesize
from cybersauce.pipeline.triage import Cluster
from cybersauce.report_context import build_envelope
from cybersauce import screen
from cybersauce.screen import safeprompt

PAGE_CHARS = 8000
MAX_LINKS_PER_PAGE = 60
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")

@dataclass
class EnrichTelemetry:
    """Per-run enrichment telemetry, owned by the caller. The report worker
    creates one per run, threads it through enrichment, and persists it —
    replacing the old FETCH_FAILURES / SCREEN_DROPS module globals and their
    implicit clear/append/drain ordering contract.

    fetch_failures: hosts that refused a fetch (darkreading.com 403s bots);
    those stories publish with coverage only, and the tally keeps the miss
    visible instead of silent. screen_drops: pages and search results the
    screen rejected — a drop must never be silent; workers/report.py persists
    these as screen_verdicts rows and surfaces the count in the run summary.
    """
    fetch_failures: dict[str, int] = field(default_factory=dict)
    screen_drops: list[dict] = field(default_factory=list)

    def record_fetch_failure(self, host: str) -> None:
        self.fetch_failures[host] = self.fetch_failures.get(host, 0) + 1

    def record_drop(
        self, url: str, kind: str, score: float, signals: list,
        error: str | None = None, extra: dict | None = None,
    ) -> None:
        entry = {
            "url": url,
            "kind": kind,
            "score": score,
            "signals": [s.as_dict() for s in signals],
        }
        if error is not None:
            entry["error"] = error
        if extra:
            entry.update(extra)
        self.screen_drops.append(entry)


def extract_urls(text: str) -> list[str]:
    return list(dict.fromkeys(m.group(0).rstrip(".,;") for m in _URL_RE.finditer(text)))


def _normalize(url: str) -> str:
    """Match store.record_story_links' identity so the ledger lines up."""
    from cybersauce.store import _normalize_url
    return _normalize_url(url)


@dataclass
class Page:
    text: str
    links: list[sourcing.PageLink]
    published: datetime | None = None


_URL_DATE_RE = re.compile(r"/(\d{4})/(\d{2})(?:/(\d{2}))?(?:/|$)")


def _parse_date(value) -> datetime | None:
    """Best-effort, total ISO-8601 parse normalized to tz-aware UTC. Any failure
    yields None; a tz-naive timestamp is assumed to be UTC."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    if s.endswith("Z"):  # Python 3.10 fromisoformat rejects the Z suffix
        s = s[:-1] + "+00:00"
    dt = None
    for candidate in (s, s[:10]):  # fall back to the date-only prefix
        try:
            dt = datetime.fromisoformat(candidate)
            break
        except ValueError:
            continue
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _jsonld_date(raw: str | None) -> datetime | None:
    """First parseable datePublished anywhere in a JSON-LD blob (object, list,
    or @graph)."""
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except Exception:  # noqa: BLE001 — malformed JSON-LD is just no date
        return None
    found: list = []

    def walk(obj) -> None:
        if isinstance(obj, dict):
            if "datePublished" in obj:
                found.append(obj["datePublished"])
            for value in obj.values():
                walk(value)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(data)
    for value in found:
        dt = _parse_date(value)
        if dt:
            return dt
    return None


def _extract_published(html: str, url: str) -> datetime | None:
    """First available publish date, in order: article:published_time meta →
    name=date / itemprop=datePublished / dc.date meta → JSON-LD datePublished →
    a /YYYY/MM/ (or /YYYY/MM/DD/) segment in the URL path. Total: None on any
    failure. Parses its own soup so JSON-LD survives (fetch_readable's parse
    decomposes <script>)."""
    try:
        soup = BeautifulSoup(html, "html.parser")
        for meta in soup.find_all("meta"):
            if (meta.get("property") or "").lower() == "article:published_time":
                dt = _parse_date(meta.get("content"))
                if dt:
                    return dt
        for meta in soup.find_all("meta"):
            name = (meta.get("name") or "").lower()
            itemprop = (meta.get("itemprop") or "").lower()
            if name == "date" or itemprop == "datepublished" or name.startswith("dc.date"):
                dt = _parse_date(meta.get("content"))
                if dt:
                    return dt
        for script in soup.find_all("script", attrs={"type": "application/ld+json"}):
            dt = _jsonld_date(script.string or script.get_text())
            if dt:
                return dt
        match = _URL_DATE_RE.search(url)
        if match:
            year, month = int(match.group(1)), int(match.group(2))
            day = int(match.group(3) or 1)
            try:
                return datetime(year, month, day, tzinfo=timezone.utc)
            except ValueError:
                return None
    except Exception:  # noqa: BLE001 — dating is best-effort, never fatal
        return None
    return None


def _text_and_links(html: str, base_url: str) -> tuple[str, list[sourcing.PageLink]]:
    """Readable text plus every outbound anchor, each tied to its sentence.

    Built in one pass so an anchor's character offset maps back to the sentence
    containing it — that sentence is what carries the attribution signal.
    """
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    parts: list[str] = []
    length = 0
    pending: list[tuple[int, str, str]] = []  # (offset, url, anchor)
    for element in soup.descendants:
        if isinstance(element, NavigableString):
            chunk = str(element).strip()
            if chunk:
                parts.append(chunk)
                length += len(chunk) + 1
        elif getattr(element, "name", None) == "a":
            href = (element.get("href") or "").strip()
            if href.lower().startswith(("http://", "https://")) or href.startswith("/"):
                anchor = element.get_text(" ", strip=True)
                pending.append((length, urljoin(base_url, href), anchor))

    text = " ".join(parts)
    spans = sourcing.split_sentences(text)
    # Every sentence of the page, shared by reference across the page's links:
    # R5 corroborates a link against organizations named anywhere in the
    # article, including sentences that carry no link of their own.
    #
    # Bounded to PAGE_CHARS, the same window fetch_readable keeps: past it the
    # text is neither screened nor shown to the model, so an entity harvested
    # there would be an attribution the model cannot check and the screener
    # never saw. On a fetched page that tail is nav, related-story rails and
    # comment threads.
    page_sentences = tuple(sentence for _, end, sentence in spans if end <= PAGE_CHARS)
    links: list[sourcing.PageLink] = []
    for offset, url, anchor in pending[:MAX_LINKS_PER_PAGE]:
        sentence = ""
        for start, end, candidate in spans:
            if start <= offset < end:
                sentence = candidate
                break
        links.append(sourcing.PageLink(url=url, anchor=anchor, sentence=sentence,
                                       page_sentences=page_sentences))
    return text, links


def fetch_readable(
    url: str, client: httpx.Client, config: Config,
    telemetry: EnrichTelemetry | None = None,
) -> Page | None:
    """Fetched pages are transient (never stored as items) but still pass the
    full screen — soft-signal policy and SafePrompt included. A quarantine
    verdict discards the page entirely, links included. Pages fail CLOSED on
    both a screener crash AND an engine-reported outage (SafePrompt down): a
    transient page is discardable. Stored rows fail closed on a crash too, but
    tolerate a SafePrompt outage by screening on heuristics — the distinction
    that remains is the outage case, where a page is dropped but a stored row
    is not, so a hosted-API blip can't silence the whole feed."""
    telemetry = telemetry if telemetry is not None else EnrichTelemetry()
    try:
        resp = client.get(url, timeout=10)
        resp.raise_for_status()
    except Exception:
        host = sourcing.registrable(url)
        if host:
            telemetry.record_fetch_failure(host)
        return None
    if "html" not in resp.headers.get("content-type", "html"):
        return None
    text, links = _text_and_links(resp.text, url)
    text = text[:PAGE_CHARS]
    if not _screen_page(text, url, config, telemetry):
        return None
    return Page(text=text, links=links, published=_extract_published(resp.text, url))


def _screen_page(
    text: str, url: str, config: Config, telemetry: EnrichTelemetry,
) -> bool:
    """The enrichment_page gate, shared by the native fetch and the TinyFish
    fallback so third-party text has exactly one way into the pipeline. True
    only when the page survives every gate; every False leaves a screen_drops
    record. Fails CLOSED on a quarantine, an engine-reported outage, and a
    screener crash alike."""
    try:
        # Page text rides in "summary" because SafePrompt sends only
        # title+summary (safeprompt.py:23); heuristics scans every field.
        verdict, score, signals, engine_meta = screen.screen_text(
            {"url": url, "summary": text}, config, kind="enrichment_page"
        )
        if verdict == screen.QUARANTINED:
            telemetry.record_drop(url, "enrichment_page", score, signals)
            return False
        errors = [m for m in engine_meta if "error" in m]
        if errors:
            # An engine that reports an outage without raising (SafePrompt
            # catches its own exceptions) gets the same fail-CLOSED treatment
            # as one that crashes: the vetted verdict above came from a
            # degraded roster, and a transient page is discardable.
            telemetry.record_drop(
                url, "enrichment_page_error", score, signals,
                error="; ".join(f"{m['engine']}: {m['error']}" for m in errors),
            )
            return False
    except Exception as e:  # noqa: BLE001 — a transient page is discardable
        # Fail CLOSED on a crash, same as stored rows now do — but here the
        # whole page is dropped, where a stored row would just be quarantined.
        # Record it anyway — an engine outage must not be invisible.
        telemetry.record_drop(url, "enrichment_page_error", 0.0, [], error=str(e)[:300])
        return False  # screener crash: fail CLOSED for transient pages
    return True


FALLBACK_PROVIDER = "native+tinyfish_fallback"
_BUDGET_KEY = "tinyfish_fetch_budget:"


def fallback_enabled(config: Config) -> bool:
    return config.enrichment.fetch_provider == FALLBACK_PROVIDER


def _budget_key() -> str:
    # The date in the key is the reset: yesterday's counter is simply never read.
    return _BUDGET_KEY + datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _budget_available(config: Config) -> bool:
    """Fails CLOSED: if the counter cannot be read we cannot prove there is
    budget left, and the fallback is optional."""
    from cybersauce import store
    try:
        conn = store.connect(config.root)
        try:
            used = int(store.kv_get(conn, _budget_key()) or 0)
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- best-effort; never raise out of enrichment
        return False
    return used < config.enrichment.tinyfish_fetch_daily_budget


def _budget_consume(config: Config) -> None:
    from cybersauce import store
    try:
        conn = store.connect(config.root)
        try:
            used = int(store.kv_get(conn, _budget_key()) or 0)
            store.kv_set(conn, _budget_key(), str(used + 1))
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 -- an unrecorded spend only loosens the cap by one
        pass


def _tinyfish_fetch_text(url: str) -> str | None:
    """Readable text of one url via TinyFish, or None on any failure (no key,
    provider error, per-url error, no content field)."""
    from cybersauce.pipeline import tinyfish
    try:
        body = tinyfish.default_client().fetch([url])
        for item in body["results"]:
            raw = tinyfish.extract_content(item)
            if raw is not None:
                # format=html, so strip markup the same way the native path
                # does; the anchors are discarded (see the caller).
                text, _ = _text_and_links(raw, url)
                return text or None
    except Exception:  # noqa: BLE001 -- ProviderError, ConfigError (no key), anything
        return None
    return None


def fetch_readable_with_fallback(
    url: str, client: httpx.Client, config: Config,
    telemetry: EnrichTelemetry | None = None,
) -> Page | None:
    """Native fetch first; TinyFish only where the native fetch itself failed
    (403 / bot-block / timeout / non-HTML -- that IS the host scope, so no host
    is routed to TinyFish pre-emptively). Where native succeeds the fallback
    never runs, so citations are preserved.

    A page the native path fetched but the SCREEN rejected is not retried: a
    quarantine is a verdict on the content, and re-fetching the same url from a
    second vendor to look for a cleaner copy is how a screen gets shopped
    around. Detected by the drop count, since fetch_readable returns None for
    both cases.
    """
    telemetry = telemetry if telemetry is not None else EnrichTelemetry()
    drops = len(telemetry.screen_drops)
    page = fetch_readable(url, client, config, telemetry)
    if page is not None:
        return page
    if len(telemetry.screen_drops) != drops or not fallback_enabled(config):
        return None
    if not _budget_available(config):
        return None
    # Charged before the call, not after screening: the API quota is spent
    # whether or not the page then survives, and the ceiling exists to protect
    # that quota.
    _budget_consume(config)
    text = _tinyfish_fetch_text(url)
    if text is None:
        return None
    text = text[:PAGE_CHARS]
    if not _screen_page(text, url, config, telemetry):
        return None
    # links=[] and published=None are the accepted cost. TinyFetch returns bare
    # URLs with no anchor text, sentence or source DOM (probe client: 23/46 native
    # failures rescued, none with citations), so this page can never yield an
    # original_source_url. Fallback-only, never a replacement, for that reason.
    return Page(text=text, links=[], published=None)


@dataclass
class Sighting:
    """One outside-corpus URL seen while enriching a story.

    origin is 'result' (a search hit) or 'citation' (a link attributed as a
    source -- by a fetched page, or since 2026-08-31 by the cluster's own feed
    raw_html; the two share the label). Both pools are already
    paywall-filtered, and attributions additionally passed pool.admissible.
    """
    url: str
    origin: str


@dataclass
class CandidatePool:
    """The only URLs the enrichment model may choose from. Order-preserving and
    deduped, because the pool renders into the prompt as-is.

    Two permissions, not one. Reading a page and linking it are different acts,
    and only the first two rules are about safety:

      fetchable  -- http(s) scheme and not paywalled. Hard security checks; the
                    scheme test is the same one observations get
                    (heuristics.py:121-128) and the paywall list is documented
                    in config.yaml as "never linked OR fetched". Governs what
                    may be FETCHED.
      admissible -- fetchable, plus not a URL an earlier digest already linked
                    (published_urls). That last rule is editorial dedup, not
                    safety. Governs what may enter the pool, and so what the
                    model may CHOOSE.

    Separating them is what lets enrichment re-read a page an earlier digest
    already linked, whose citations may name a primary document we have never
    linked. What that page cannot do is come back: the pool still gates
    membership and _build_enrichment.valid_url() still requires it, so the URL
    itself can never be chosen as coverage or source again. What it DOES
    contribute -- citations, outbound links, its readable text in the prompt,
    a publish date -- passes exactly the same admission and screening as any
    other fetched page. The invariant is about the re-read URL, not about
    limiting what reading it yields."""
    paywalled_domains: list[str]
    published: set[str]  # normalized per store._normalize_url
    urls: list[str] = field(default_factory=list)

    def fetchable(self, url: str) -> bool:
        return (
            url.lower().startswith(("http://", "https://"))
            and not websearch.is_paywalled(url, self.paywalled_domains)
        )

    def admissible(self, url: str) -> bool:
        return self.fetchable(url) and _normalize(url) not in self.published

    def add(self, url: str) -> bool:
        if url in self.urls or not self.admissible(url):
            return False
        self.urls.append(url)
        return True

    def __contains__(self, url: object) -> bool:
        return url in self.urls


@dataclass
class Material:
    """Everything one story's enrichment gathered before the LLM call."""
    pool: CandidatePool
    results: list[websearch.SearchResult]
    pages: list[tuple[str, str]]          # (url, readable text)
    page_dates: dict[str, datetime]       # normalized url -> published
    attributions: list[sourcing.SourceCandidate]


@dataclass
class Enrichment:
    headline: str
    tldr: str
    bullets: list[str]
    best_coverage_url: str | None
    original_source_url: str | None
    sightings: list[Sighting] = field(default_factory=list)
    # The page whose citation produced original_source_url, when one did.
    # None for a source the model picked out of the candidate pool, which on
    # the 2026-08-31 corpus is most of them (only 22% of published sources
    # ever passed through the citation channel). Provenance ranks and never
    # vetoes, so this records evidence rather than gating publication.
    # render._best_row is its consumer.
    source_attributed_by: str | None = None


def _candidate_urls(cluster: Cluster, results: list[websearch.SearchResult]) -> list[str]:
    urls: list[str] = [r["link"] for r in cluster.rows if r["link"]]
    for row in cluster.rows:
        urls.extend(extract_urls((row["summary"] or "") + " " + (row["raw_html"] or "")))
    urls.extend(r.url for r in results)
    return list(dict.fromkeys(urls))


def _interleave(own: list[str], found: list[str]) -> list[str]:
    """Alternate two fetch queues, starting with `own`, draining the survivor.

    A reserved slice expressed as a loop. The 2026-08-03 source-first spec named
    the ordering as a contributing factor — "the fetch loop orders search
    results first, so max_fetches_per_story is consumed by news" — but a plain
    reorder is not the fix: cluster.rows is unbounded (triage.py:157), so
    own-first-wholesale lets a six-outlet story spend the entire budget on its
    own coverage and never search at all. Alternating bounds both sides without
    a second config knob, and the spill is free when either queue empties.
    """
    out: list[str] = []
    for pair in zip_longest(own, found):
        out.extend(url for url in pair if url is not None)
    return out


def screened_results(
    results: list[websearch.SearchResult], config: Config,
    telemetry: EnrichTelemetry | None = None,
) -> list[websearch.SearchResult]:
    """Search snippets reach the prompt at enrich.py's material assembly, so
    they get the same screen as fetched pages."""
    telemetry = telemetry if telemetry is not None else EnrichTelemetry()
    kept = []
    for result in results:
        try:
            verdict, score, signals, engine_meta = screen.screen_text(
                {"url": result.url, "title": result.title, "summary": result.snippet},
                config,
                kind="enrichment_page",
            )
        except Exception as e:  # noqa: BLE001 — a transient result is discardable
            # Fail closed, as for pages. Record it anyway — an engine outage
            # must not be invisible.
            telemetry.record_drop(result.url, "search_result_error", 0.0, [], error=str(e)[:300])
            continue  # fail closed, as for pages
        if verdict == screen.QUARANTINED:
            telemetry.record_drop(result.url, "search_result", score, signals)
            continue
        errors = [m for m in engine_meta if "error" in m]
        if errors:
            # Engine-reported outage: fail closed, same as a crash (see
            # fetch_readable) — a degraded-roster vet is not a vet.
            telemetry.record_drop(
                result.url, "search_result_error", score, signals,
                error="; ".join(f"{m['engine']}: {m['error']}" for m in errors),
            )
            continue
        kept.append(result)
    return kept


def _row_get(row, key):
    """cluster.rows may be sqlite3.Row or dict; both can lack a column."""
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return None


def _cluster_reference_date(cluster: Cluster) -> datetime | None:
    """Anchor for "old": the freshest thing that actually entered the feed for
    this cluster — max parseable row `published`, else max `first_seen`."""
    published = [d for d in (_parse_date(_row_get(r, "published"))
                             for r in cluster.rows) if d]
    if published:
        return max(published)
    first_seen = [d for d in (_parse_date(_row_get(r, "first_seen"))
                              for r in cluster.rows) if d]
    if first_seen:
        return max(first_seen)
    return None


def _gate_recency(
    url: str | None, page_dates: dict[str, datetime], client: httpx.Client,
    config: Config, reference: datetime | None, max_age: int,
    telemetry: EnrichTelemetry | None = None,
) -> str | None:
    """Drop a chosen URL whose page predates the cluster reference by more than
    max_age days. Fail-open: no resolvable date → keep the url unchanged."""
    telemetry = telemetry if telemetry is not None else EnrichTelemetry()
    if url is None:
        return None
    date = page_dates.get(_normalize(url))
    if date is None:
        # Chosen URLs only, so ≤2 extra fetches per story. Reuses the screened
        # fetch so a quarantined page still can't feed us a date.
        page = fetch_readable(url, client, config, telemetry)
        if page is not None:
            date = page.published
    if date is None:
        return url  # fail-open on a dateless source
    if reference is not None and date < reference - timedelta(days=max_age):
        telemetry.record_drop(
            url, "stale_source", 0.0, [],
            extra={"published": date.isoformat(), "reference": reference.isoformat()},
        )
        return None
    return url


def _feed_attributions(cluster: Cluster) -> list[sourcing.SourceCandidate]:
    """Attributed sources mined from the cluster's own stored feed raw_html.

    The same two functions production runs on a fetched page, pointed at the
    channel the 2026-08-03 spec actually validated R4 against: "Run over the
    911 corpus items carrying raw_html ... 40 candidates survive all three
    gates." Until now source_candidates ran only on fetched pages, so that
    corpus was an input the pipeline never read.

    It is the only channel left when an outlet refuses automated requests
    (SF R8 -- securityboulevard.com and darkreading.com both 403).

    A row with no link is skipped. same_site("", url) is False for every url,
    so without a base the R2 off-host gate silently passes everything and the
    row would offer its own self-links as sources -- the exact failure R2
    exists to prevent, on the channel with no other precision gate.

    No new trust surface: _candidate_urls already feeds
    extract_urls(summary + raw_html) into the pool, so URLs from this HTML are
    admitted today. This reads the same bytes' anchors properly instead of
    recovering only URLs typed out as literal prose.
    """
    out: list[sourcing.SourceCandidate] = []
    seen: set[str] = set()
    for row in cluster.rows:
        try:
            base = (_row_get(row, "link") or "").strip()
            raw = _row_get(row, "raw_html") or ""
            # A registrable HOST, not merely a non-empty string: R2 compares
            # registrable domains, and registrable("") is "", so a link with
            # no host (urn:, tag:, a bare path) makes same_site False for
            # every url and the off-host gate passes the outlet's own
            # related-story rail straight through to the R6 fallback.
            if not sourcing.registrable(base) or not raw:
                continue
            _, links = _text_and_links(raw, base)
            found = sourcing.source_candidates(base, links)
        except Exception:  # noqa: BLE001 -- malformed feed html is just no candidates
            continue
        for candidate in found:
            if candidate.url not in seen:
                seen.add(candidate.url)
                # sourcing parses markup and cannot know where the bytes came
                # from; this is the only place that does.
                out.append(replace(candidate, channel="feed"))
    return out


def _gather_material(
    cluster: Cluster, config: Config, client: httpx.Client,
    published: set[str], telemetry: EnrichTelemetry,
) -> Material:
    """Search, screen, seed the candidate pool, fetch pages, harvest
    citations. Network and screening live here; everything after is
    deterministic."""
    query = cluster.label.replace("-", " ")
    if cluster.cve_ids:
        query += " " + " ".join(cluster.cve_ids)
    results = screened_results(
        websearch.strip_paywalled(
            websearch.search(query, client, config=config), config.paywalled_domains
        ),
        config, telemetry,
    )
    pool = CandidatePool(
        paywalled_domains=config.paywalled_domains, published=published
    )
    candidates = _candidate_urls(cluster, results)
    for url in candidates:
        pool.add(url)

    max_fetches = config.enrichment.max_fetches_per_story
    pages: list[tuple[str, str]] = []
    page_dates: dict[str, datetime] = {}
    attributions: list[sourcing.SourceCandidate] = []
    result_urls = {r.url for r in results}
    # Snapshot the fetch order up front: pages can reveal further citation
    # links (e.g. vendor advisories) that become *choosable* mid-loop, but
    # never fetched themselves.
    #
    # Two queues, alternating (see _interleave). `own` is the cluster's own
    # links -- row links first, then URLs found in summary+raw_html -- and is
    # the only channel whose citations point at THIS story. `found` is the
    # search results in rank order.
    #
    # Both are filtered by `fetchable`, NOT `admissible`: a page an earlier
    # digest already linked stays unlinkable but is still worth reading, since
    # its citations may name a source we have never linked.
    #
    # `own` is ordered on two keys, in this order:
    #   1. row links before URLs scraped out of row text. A row link is an
    #      article; a scraped URL is as likely to be a tag page or a
    #      FeedBurner tracker.
    #   2. within each tier, unpublished before published -- a published page
    #      was fetched and mined when it was published, so its marginal yield
    #      is lower than a link we have never opened, and slots are scarce.
    #
    # Key 1 has to dominate. Partitioning on publication alone sinks a
    # re-covered story's own article below every scraped URL, which spends the
    # `own` half of the budget on junk and leaves the article unread -- undoing
    # C1 for the exact population the fetch/link split exists to serve.
    row_links = {u for u in (_row_get(r, "link") for r in cluster.rows) if u}
    own = [u for u in candidates
           if u not in result_urls and pool.fetchable(u)]
    own.sort(key=lambda u: (u not in row_links, not pool.admissible(u)))
    for url in _interleave(own, [r.url for r in results if pool.fetchable(r.url)]):
        if len(pages) >= max_fetches:
            break
        page = fetch_readable_with_fallback(url, client, config, telemetry)
        if not page:
            continue
        pages.append((url, page.text))
        if page.published:
            page_dates[_normalize(url)] = page.published
        for candidate in sourcing.source_candidates(url, page.links):
            if pool.admissible(candidate.url) and candidate.url not in {
                a.url for a in attributions
            }:
                attributions.append(candidate)
        for found in extract_urls(page.text) + [l.url for l in page.links]:
            pool.add(found)

    # Feed raw_html last, so the DETERMINISTIC path stays additive: a feed
    # candidate decides only where the live read of that same article yielded
    # none -- the SF R8 case this channel exists for. That rule used to ride on
    # position in this list, because _build_enrichment took the first
    # domain_match; since R6 was scoped by provenance it is enforced by
    # `channel` in _deterministic_source instead, which is where the count
    # lives. Appending here now only preserves reading order.
    #
    # The model path is NOT additive and the claim must not be stretched to
    # cover it. These candidates render into the prompt's attribution block and
    # their URLs enter the pool, so a story that gets source X today can get Y.
    # The delta is small (extract_urls already catches most hrefs) but real:
    # BeautifulSoup unescapes &amp; in query strings where the regex does not.
    # That is exactly why superseding happens at the count and not here: a
    # candidate the live read outranks must still reach the model.
    for candidate in _feed_attributions(cluster):
        if pool.admissible(candidate.url) and candidate.url not in {
            a.url for a in attributions
        }:
            attributions.append(candidate)

    # Attributed links are candidates in their own right: the model may only
    # choose URLs from the pool.
    for candidate in attributions:
        pool.add(candidate.url)
    return Material(pool=pool, results=results, pages=pages,
                    page_dates=page_dates, attributions=attributions)


def _build_prompt(cluster: Cluster, material: Material, config: Config):
    material_parts = [
        f"[feed item — {row['source']}] {row['title']}\n{row['summary']}"
        for row in cluster.rows
    ]
    material_parts += [
        f"[search result] {r.title} ({r.url}): {r.snippet}"
        for r in material.results
    ]
    material_parts += [
        f"[fetched page {url}]\n{text}" for url, text in material.pages
    ]
    # `cited by` is what lets the model act on the citation edge at all: the
    # block pools candidates from every page read for this story, so without it
    # the model cannot tell a source the chosen coverage itself cited from one
    # an unrelated search hit cited. Measured 2026-08-31, that distinction is
    # real -- 9 of 22 reachable published pairs had no citation relationship.
    attribution_lines = "\n".join(
        f"- {c.url}\n  cited as: \"{c.anchor}\"\n  in: {c.sentence}"
        + (f"\n  names: {c.entity}" if c.corroborated else "")
        + (f"\n  cited by: {c.origin}" if c.origin else "")
        for c in material.attributions
    ) or "(none)"
    template = (config.root / "prompts" / "enrich.md").read_text(encoding="utf-8")
    return build_envelope(
        template,
        {
            "label": cluster.label,
            "cve_ids": ", ".join(cluster.cve_ids) or "none",
            "candidate_urls": "\n".join(material.pool.urls) or "(none)",
            "attributions": attribution_lines,
            "material": "\n\n".join(material_parts),
        },
        untrusted={"material", "attributions"},
    )


def _duplicates_coverage(url: str | None, coverage: str | None) -> bool:
    """True when a candidate source is really the coverage again.

    Two ways that happens: the outlet citing itself (same site), and one
    document reached through two domains' URL forms (an arXiv paper and its
    10.48550 DOI -- which is how llm-agent-context-exfiltration shipped the
    same paper as both links). Both hand the reader one page twice under two
    labels, so both are rejected here rather than in each caller.
    """
    if not url or not coverage:
        return False
    return (sourcing.same_site(url, coverage)
            or sourcing.same_document(url, coverage))


def _deterministic_source(
    attributions: list[sourcing.SourceCandidate], coverage: str | None
) -> str | None:
    """SF R6, scoped by provenance: take a source without the model only when
    the field is UNAMBIGUOUS -- exactly one domain-matched candidate.

    Tier 1 is the chosen coverage's own citations, which is the frame the
    2026-08-03 spec was written in and the scope that makes "exactly one"
    common rather than rare. One article cites zero, one or two off-host
    attributed documents; the pooled field across every page read for a story
    is routinely larger, and the 2026-08-31 syndication/R5 and input-coverage
    work made it larger still. Implementing "exactly one" against the pool
    would have turned every recall gain into a source-rate loss.

    Tier 2 is the pooled field, reached only when tier 1 is EMPTY, never when
    it is ambiguous. Two corroborated candidates cited by the coverage itself
    is exactly the case R6 leaves to the model, and widening the field there
    could only produce a less grounded pick from a more ambiguous set. Tier 2
    exists because provenance RANKS and never vetoes: on the 2026-08-31 corpus
    only 22% of published sources ever passed through the citation channel, so
    a coverage-only rule would have nulled the other 78% and breached both
    source-rate floors.

    Counting is over domain_match, not `corroborated`. R4's measurement
    narrowed the trusted set to domain matches, so a path-only candidate --
    a class with a measured false-positive rate (TanStack matching a rival's
    URL slug) -- neither wins the pick nor suppresses a genuine one.

    One article read twice does not count twice. A row's live page and that
    row's stored raw_html carry the SAME origin, so without `channel` two
    reads of one article would look like two competing citations and R6 would
    refuse a pick that is not actually ambiguous. Where both reads produced a
    citation for an origin, C3 settles which wins: the live read, whose
    boilerplate stripping makes its citation set the cleaner of the two. This
    is a judgment about read quality, not a measured result -- the RSS excerpt
    is simply a worse view of the same article. Superseding happens HERE, at
    the count, and never at admission: a candidate the live read outranks
    still reaches the model, the pool and discovery sightings.
    """
    # Normalized on both sides, like the coverage comparison below: a fetch URL
    # and the row link it came from can differ by a trailing slash, and a miss
    # here would silently restore the false ambiguity this rule exists to stop.
    superseded = {_normalize(c.origin) for c in attributions
                  if c.channel == "page" and c.origin}
    usable = [c for c in attributions
              if c.domain_match and not _duplicates_coverage(c.url, coverage)
              and not (c.channel == "feed" and _normalize(c.origin) in superseded)]
    key = _normalize(coverage) if coverage else ""
    own = [c for c in usable if key and c.origin and _normalize(c.origin) == key]
    if own:
        return own[0].url if len(own) == 1 else None
    return usable[0].url if len(usable) == 1 else None


def _build_enrichment(
    parsed: dict, material: Material, cluster: Cluster, config: Config,
    client: httpx.Client, telemetry: EnrichTelemetry,
) -> Enrichment | None:
    """Validate the model's verdict against the pool and gates. Deterministic;
    raises on programming errors instead of masking them as fallbacks."""
    def valid_url(value) -> str | None:
        return value if isinstance(value, str) and value in material.pool else None

    headline = parsed.get("headline")
    tldr = parsed.get("tldr")
    if not isinstance(headline, str) or not isinstance(tldr, str):
        return None
    raw_bullets = parsed.get("bullets")
    bullets = [
        b.strip() for b in (raw_bullets if isinstance(raw_bullets, list) else [])
        if isinstance(b, str) and b.strip()
    ]

    coverage = valid_url(parsed.get("best_coverage_url"))
    original = valid_url(parsed.get("original_source_url"))
    # A "source" that is really the coverage again -- the outlet citing itself,
    # or the same document under another domain's URL form.
    if _duplicates_coverage(original, coverage):
        original = None
    # The model declined but an article named a source outright: take it, and
    # only when the field is unambiguous -- see _deterministic_source.
    if original is None:
        original = _deterministic_source(material.attributions, coverage)
    # Look up the citing page BEFORE rewrite_url renames the URL out from
    # under the lookup (arxiv /abs/ -> /html/ is exactly that rename).
    attributed_by = next(
        (c.origin for c in material.attributions
         if c.url == original and c.origin), None) if original else None

    page_links = [l for _, text in material.pages for l in extract_urls(text)]
    if original:
        original = sourcing.rewrite_url(original, page_links)

    # Recency gate — the single choke point, mirroring the same-site check:
    # a month-old canonical page picked as the source/coverage is dropped so
    # a fresh story doesn't re-publish old news under old links.
    reference = _cluster_reference_date(cluster)
    max_age = config.enrichment.max_source_age_days
    original = _gate_recency(
        original, material.page_dates, client, config, reference, max_age,
        telemetry)
    coverage = _gate_recency(
        coverage, material.page_dates, client, config, reference, max_age,
        telemetry)
    if original is None:
        attributed_by = None  # the gate dropped the source; its provenance goes too

    # Both pools are already paywall-filtered; recording them is free —
    # discovery pays for no extra network calls.
    sightings = [Sighting(url=r.url, origin="result") for r in material.results]
    sightings += [
        Sighting(url=c.url, origin="citation") for c in material.attributions
    ]
    return Enrichment(
        headline=headline.strip(),
        tldr=tldr.strip(),
        bullets=bullets,
        best_coverage_url=coverage,
        original_source_url=original,
        sightings=sightings,
        source_attributed_by=attributed_by,
    )


def enrich_cluster(
    cluster: Cluster, config: Config, client: httpx.Client,
    published: set[str] | None = None,
    telemetry: EnrichTelemetry | None = None,
) -> Enrichment | None:
    telemetry = telemetry if telemetry is not None else EnrichTelemetry()
    try:
        material = _gather_material(
            cluster, config, client, published or set(), telemetry)
        raw = synthesize(
            _build_prompt(cluster, material, config), config,
            model=config.enrichment.model, max_tokens=1500,
            # A reasoning-capable enrichment model spends its whole 1000-token
            # budget thinking and returns empty, silently degrading the story
            # block to a bare title (part of the 2026-09-01 noise regression).
            # 400 is plenty; the remaining headroom covers headline+tldr+bullets.
            reasoning={"max_tokens": 400},
        )
        parsed = json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip()))
        return _build_enrichment(
            parsed, material, cluster, config, client, telemetry)
    except Exception as e:
        print(f"enrich: {cluster.label} failed ({e}); falling back")
        return None


def _section_key(cluster: Cluster) -> str:
    # mirrors render.section_tag routing (render imports this module, so the
    # mapping can't be shared): low-coverage stories go to UNDER-REPORTED,
    # everything else sections by kind
    return "under-reported" if cluster.low_coverage else cluster.kind


def enrich_clusters(
    clusters: list[Cluster], config: Config, published: set[str] | None = None,
    telemetry: EnrichTelemetry | None = None,
) -> dict[str, Enrichment]:
    telemetry = telemetry if telemetry is not None else EnrichTelemetry()
    if not config.enrichment.enabled:
        return {}
    per_section = config.enrichment.max_stories_per_section
    taken: dict[str, int] = {}
    out: dict[str, Enrichment] = {}
    deadline = float(
        (config.screen.get("safeprompt") or {}).get(
            "deadline_seconds", safeprompt.DEFAULT_DEADLINE_SECONDS
        )
    )
    with httpx.Client(follow_redirects=True,
                      headers={"User-Agent": "cybersauce/0.3 (+rss digest bot)"}
                      ) as client, safeprompt.enrichment_budget(client, deadline):
        for cluster in sorted(clusters, key=lambda c: -c.impact):
            section = _section_key(cluster)
            if taken.get(section, 0) >= per_section:
                continue
            result = enrich_cluster(cluster, config, client, published, telemetry=telemetry)
            if result is not None:
                out[cluster.label] = result
                taken[section] = taken.get(section, 0) + 1
    return out
