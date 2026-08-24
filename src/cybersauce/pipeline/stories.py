"""Cross-run story memory: fingerprints published clusters so later coverage
of the same story is suppressed (or promoted to an UPDATE)."""
from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import urlparse

from cybersauce import store
from cybersauce.pipeline import sourcing
from cybersauce.pipeline.triage import Cluster

_NORM_RE = re.compile(r"[^a-z0-9]+")


def fingerprint(label: str, cve_ids: list[str]) -> str:
    base = _NORM_RE.sub("-", label.lower()).strip("-")
    ids = sorted({c.upper() for c in cve_ids})
    return "+".join([base, *ids]) if ids else base


# --- token matching -------------------------------------------------------
# Exact fingerprint equality never fires in practice: the label is LLM-written
# and drifts between runs ("...-hack" vs "...-attack", words reordered, a CVE
# id appended). Matching on the word set instead survives that drift, and
# dropping CVE number fragments keeps "foo" and "foo-cve-2026-16232" identical.

# Vendor names the model writes both glued and hyphenated across runs. Split
# the glued form so "huggingface" and "hugging-face" share their vendor tokens;
# left ungued the two labels are disjoint and a story fragments into aliases.
_GLUED_VENDORS = {"huggingface": "hugging-face"}


def label_tokens(label: str) -> set[str]:
    """Word set of a label or fingerprint, minus CVE-id fragments."""
    text = label.lower()
    for glued, split in _GLUED_VENDORS.items():
        text = text.replace(glued, split)
    words = _NORM_RE.sub("-", text).strip("-").split("-")
    return {w for w in words if w and w != "cve" and not w.isdigit()}


def similarity(a: set[str], b: set[str]) -> float:
    """Jaccard overlap; 0.0 when either side is empty."""
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


@dataclass(frozen=True)
class Thresholds:
    """Bars for calling a cluster re-coverage of an already-published story.

    One flat label threshold cannot serve both halves of the feed. Measured
    over a week of production stories, real narrative repeats drift far more
    than the old 0.8 bar allowed (Levi Strauss scored 0.00, Suisun City 0.50),
    while distinct vulnerabilities in one product sit *above* it
    ("tp-link-omada-hardcoded-certificates" vs "...-hardcoded-crypto-keys",
    0.44). Label overlap alone therefore can't separate them — but CVE ids can,
    so when both sides carry them they decide, and the label is only consulted
    when that evidence is absent."""

    narrative: float = 0.5   # neither side carries CVE ids: label is all we have
    mixed: float = 0.6       # exactly one side does: lean stricter
    cve_overlap: float = 0.5  # both do: Jaccard over the id sets, so a 10-CVE
                              # vendor roundup brushing a single-CVE story on
                              # one id stays a separate story


UPDATE_COOLDOWN_HOURS = 168.0  # a published story may be updated once a week
UPDATE_MAX_REPORTS = 2         # ...and never more than twice in total


def _row_cve_ids(row) -> set[str]:
    try:
        return {c.upper() for c in json.loads(row["cve_ids"] or "[]")}
    except (TypeError, ValueError):
        return set()


def _row_tokens(row) -> set[str]:
    return label_tokens(row["fingerprint"]) | _row_cve_ids(row)


def _row_headline(row) -> str:
    try:
        return row["headline"] or ""
    except (IndexError, KeyError):
        return ""


def _text_score(
    label: str, headline: str, row_label: str, row_headline: str
) -> float:
    """Best overlap across the label/headline pairings. The label is a slug the
    model invented this run; the headline is the words an outlet actually
    published. Either can carry the match on its own — Levi Strauss shared no
    label tokens at all and only the headlines connected the two runs."""
    ours = [label_tokens(t) for t in (label, headline) if t]
    theirs = [label_tokens(t) for t in (row_label, row_headline) if t]
    return max(
        (similarity(a, b) for a in ours for b in theirs), default=0.0
    )


def match_published(
    label: str,
    cve_ids: list[str],
    index_rows: list,
    thresholds: Thresholds,
    headline: str = "",
) -> str | None:
    """Fingerprint of the published story this label is re-coverage of, or None.

    Best score wins; ties go to the most recently updated story."""
    ids = {c.upper() for c in cve_ids}
    best: tuple[float, str, str] | None = None
    for row in index_rows:
        row_ids = _row_cve_ids(row)
        if ids and row_ids:
            # Both sides name CVEs, so the ids settle it in both directions:
            # a shared id makes them one story however unalike the labels read,
            # and disjoint ids make them separate however alike they read.
            score = similarity(ids, row_ids)
            if score < thresholds.cve_overlap:
                continue
        else:
            bar = thresholds.mixed if (ids or row_ids) else thresholds.narrative
            score = _text_score(
                label, headline, row["fingerprint"], _row_headline(row))
            if score < bar:
                continue
        key = (score, row["last_updated"] or "", row["fingerprint"])
        if best is None or key > best:
            best = key
    return best[2] if best else None


# --- post-enrichment re-coverage backstop ---------------------------------
# The pre-enrichment pass only has the generic cluster label to match on. Once
# enrichment has run we hold two far richer signals the label lacked: the real
# headline an outlet published, and the slug of the canonical URL the enrich LLM
# chose. A month-old repost whose label drifted past the pre-enrichment matcher
# is still the same story when its chosen canonical page is the same one — this
# is the semantic backstop that catches it.

# Registrable-TLD fragments and generic path segments that carry no story
# identity — dropped so a URL slug reduces to its meaningful words.
_SLUG_STOPWORDS = {
    "com", "net", "org", "io", "co", "uk", "gov", "edu", "www",
    "index", "blog", "news", "article", "articles", "post", "posts",
    "story", "stories", "html", "htm", "php", "amp", "en",
}


def _host_tokens(url: str | None) -> set[str]:
    if not url:
        return set()
    return label_tokens(sourcing.registrable(url)) - _SLUG_STOPWORDS


def _path_tokens(url: str | None) -> set[str]:
    if not url:
        return set()
    return label_tokens(urlparse(url).path) - _SLUG_STOPWORDS


def match_enriched(
    cluster: Cluster,
    enrichment,
    story_rows: list,
    thresholds: Thresholds,
    sightings_index: dict[str, str],
) -> str | None:
    """Fingerprint of a prior story this enriched cluster is re-coverage of, or
    None — the post-enrichment backstop the pre-enrichment label match can't be.

    Three signals, in precedence order:
    1. the enriched headline, run through the same `match_published` machinery
       the pre-enrichment pass uses (far more specific than the cluster label);
    2. the host+slug tokens of the chosen canonical URLs, as a synthetic label,
       through the same matcher — catches a repost pointing at the same primary;
    3. a moderate slug overlap *corroborated* by a `discovery_sightings` host
       hit. Neither half fires alone: a bare shared host (openai.com across
       unrelated stories) is noise, and a lone incidental token is below the bar.
    """
    headline = getattr(enrichment, "headline", "") or ""
    original = enrichment.original_source_url
    coverage = enrichment.best_coverage_url

    # Signal 1 — the real headline.
    fp = match_published(
        cluster.label, cluster.cve_ids, story_rows, thresholds, headline=headline)
    if fp:
        return fp

    # Signal 2 — the chosen URLs' full slug (host + path) as a synthetic label.
    slug = (_host_tokens(original) | _path_tokens(original)
            | _host_tokens(coverage) | _path_tokens(coverage))
    if slug:
        fp = match_published(
            " ".join(sorted(slug)), [], story_rows, thresholds, headline=headline)
        if fp:
            return fp

    # Signal 3 — slug path overlap confirmed by a sighting of the chosen host.
    path_tokens = _path_tokens(original) | _path_tokens(coverage)
    hosts = {sourcing.registrable(u) for u in (original, coverage) if u}
    best: tuple[int, str, str] | None = None
    for row in story_rows:
        if not any(sightings_index.get(h) == row["fingerprint"] for h in hosts):
            continue
        shared = path_tokens & (
            label_tokens(row["fingerprint"]) | label_tokens(_row_headline(row)))
        if len(shared) < 2:  # one shared word plus a shared host is still noise
            continue
        key = (len(shared), row["last_updated"] or "", row["fingerprint"])
        if best is None or key > best:
            best = key
    return best[2] if best else None


def recover_verdict(
    cluster: Cluster,
    enrichment,
    story_rows: list,
    thresholds: Thresholds,
    sightings_index: dict[str, str],
    by_fingerprint: dict,
    now: datetime,
    cooldown_hours: float,
    max_reports: int,
) -> tuple[str | None, bool]:
    """Decide what a just-enriched cluster is: `(fingerprint, keep_as_update)`.

    - `(None, False)` — not re-coverage; publish normally.
    - `(fp, True)` — re-coverage the model flagged as a material update, within
      its budget: record under `fp` but keep rendering it.
    - `(fp, False)` — re-coverage to suppress; route its rows to `duplicate`.

    Routes through the very same update gate the pre-enrichment pass uses, so a
    permitted update still gets through and everything else is suppressed."""
    fp = match_enriched(cluster, enrichment, story_rows, thresholds, sightings_index)
    if not fp:
        return None, False
    keep = cluster.is_update and update_allowed(
        by_fingerprint.get(fp), now,
        cooldown_hours=cooldown_hours, max_reports=max_reports)
    return fp, keep


def update_allowed(
    row,
    now: datetime,
    cooldown_hours: float = UPDATE_COOLDOWN_HOURS,
    max_reports: int = UPDATE_MAX_REPORTS,
) -> bool:
    """Whether a story the triage LLM called a material update may republish.

    The model's bar for "material" is a restatement away from re-coverage — it
    justified four Metabase repeats in three days with "confirms active
    exploitation", which is what every downstream outlet writes. So the flag
    buys a story one extra appearance, a week apart, and nothing more. A story
    that has aged out of memory (row is None) can't be verified, so it doesn't
    get the benefit of the doubt."""
    if row is None:
        return False
    if (row["report_count"] or 1) >= max_reports:
        return False
    try:
        last = datetime.fromisoformat(row["last_updated"])
    except (TypeError, ValueError):
        return False
    return now - last >= timedelta(hours=cooldown_hours)


def candidates_for(token_sets: list[set[str]], index_rows: list, limit: int) -> list:
    """Published stories worth showing the triage LLM: those sharing at least
    one token or CVE id with the batch, best overlap first, capped at `limit`.

    The full index runs to hundreds of rows (~24k tokens); handing the model
    only plausible candidates is both cheaper and markedly more accurate."""
    scored = []
    for row in index_rows:
        row_tokens = _row_tokens(row)
        overlap = max((len(ts & row_tokens) for ts in token_sets), default=0)
        if overlap:
            scored.append((overlap, row["last_updated"] or "", row))
    scored.sort(key=lambda s: (s[0], s[1]), reverse=True)
    return [row for _, _, row in scored[:limit]]


# Titles that carry no information. Every Mastodon item arrives as "No Title"
# (a toot has a body, not a headline), and storing that as a story's headline
# would match it against every other untitled story.
_PLACEHOLDER_TITLES = {"no title", "untitled", "untitled item", "(no title)"}


def cluster_headline(cluster: Cluster, enrichment=None) -> str:
    """The words a reader actually saw, for matching later coverage against.

    Prefers the enriched headline, then the first usable row title, and only
    falls back to the slug when there is nothing better — a headline equal to
    the label carries no information the fingerprint doesn't already have."""
    if enrichment is not None and getattr(enrichment, "headline", ""):
        return enrichment.headline
    for row in cluster.rows:
        try:
            title = (row["title"] or "").strip()
        except (IndexError, KeyError, TypeError):
            continue
        if title and title.lower() not in _PLACEHOLDER_TITLES:
            return title
    return cluster.label


def record_published(
    conn: sqlite3.Connection,
    clusters: list[Cluster],
    enrichments: dict | None = None,
    matched: dict[str, str] | None = None,
) -> None:
    """Fingerprint each published story and record the URLs it linked, so a
    later run can neither relink the same URL nor re-report the same story.

    `matched` maps a cluster label to the fingerprint of the story it is
    re-coverage of. Recording under that fingerprint instead of minting one
    from the drifted label keeps a story to a single row: aliases
    ("us-water-system-cyberattacks" beside "us-water-systems-cyberattacks-2026")
    split a story's history in two and leave each half easier to miss next
    time."""
    enrichments = enrichments or {}
    matched = matched or {}
    for cluster in clusters:
        enrichment = enrichments.get(cluster.label)
        fp = matched.get(cluster.label) or fingerprint(cluster.label, cluster.cve_ids)
        store.upsert_story(
            conn, fp, cluster_headline(cluster, enrichment), cluster.cve_ids)
        links: list[tuple[str, str]] = []
        if enrichment is not None:
            if enrichment.best_coverage_url:
                links.append((enrichment.best_coverage_url, "coverage"))
            if enrichment.original_source_url:
                links.append((enrichment.original_source_url, "original"))
        # story_block falls back to the cluster's own link when enrichment
        # supplied no coverage URL — the ledger has to record what was shown.
        if not any(role == "coverage" for _, role in links):
            for row in cluster.rows:
                if row["link"]:
                    links.append((row["link"], "coverage"))
                    break
        # Always record the discovering (seed) article. via_line now links it,
        # so the ledger has to know it was shown — and published_urls must block
        # re-linking it later. Appended last: the (fingerprint, url) primary key
        # dedupes a seed URL that is also coverage/original, first role wins.
        seed_link = next((r["link"] for r in cluster.rows if r["link"]), None)
        if seed_link:
            links.append((seed_link, "seed"))
        store.record_story_links(conn, fp, links)
        if enrichment is not None and enrichment.sightings:
            store.record_sightings(
                conn, fp, [(s.url, s.origin) for s in enrichment.sightings]
            )
