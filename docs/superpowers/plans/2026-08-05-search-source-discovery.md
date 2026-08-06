# Search-derived source discovery — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the Brave search results and attributed citations that story enrichment already produces — and currently discards — into source candidates, so the source list can grow from signal outside the existing corpus.

**Architecture:** `enrich_cluster` collects the URLs it already has into `Enrichment.sightings`; `stories.record_published` persists them to a new `discovery_sightings` table keyed by story fingerprint; a new `search_results` discovery adapter tallies them by registrable domain, resolves domains crossing a threshold to a feed URL, and emits Observations through the existing screen → merge → promote → curate path. `enrich` gains no database dependency and only `discover` creates Observations, so existing trust boundaries hold.

**Tech Stack:** Python 3.13, `uv`, sqlite3, httpx (+ `httpx.MockTransport` in tests), BeautifulSoup, pytest + pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-08-05-brave-source-discovery-design.md`

## Global Constraints

- Adapters never write vetted state, never edit the source list, never post. They emit `Observation`s only.
- Every untrusted URL reaches consumers only after `screen.screen_observations`. Do not bypass it.
- `promote_candidates` is not modified. The `search` provenance promotes at threshold 1 because counting happens in the adapter.
- Unknown discovery adapter names are a `ConfigError` — a new adapter must be added to `KNOWN_ADAPTERS` **and** `_DEFAULT_DISCOVERY` in `src/cybersauce/config.py`.
- Domain comparisons use `sourcing.registrable()`, never `link_extraction._domain()` — only the former handles `co.uk`-style suffixes.
- Sighting origins are `'result'` (Brave) and `'citation'` (attributed link). The Observation provenance is `'search'`. These are different columns in different tables; do not conflate them.
- Tests are network-free. Use `httpx.MockTransport` via the `conftest.make_client` helper for async clients.
- Run tests with `uv run pytest`.

## File Structure

| File | Responsibility |
|---|---|
| `src/cybersauce/store.py` | `discovery_sightings` schema; `record_sightings`, `domain_sighting_counts`, `prune_sightings`, `recent_stories` |
| `src/cybersauce/pipeline/enrich.py` | `Sighting` dataclass; `Enrichment.sightings`; collection from both pools |
| `src/cybersauce/pipeline/stories.py` | Persist sightings inside `record_published` |
| `src/cybersauce/pipeline/websearch.py` | `freshness` parameter on `search()` |
| `src/cybersauce/workers/report.py` | `prune_sightings` call |
| `src/cybersauce/discovery/feeds.py` | **New.** `feed_links(soup, base_url)` — shared by inbox and the new adapter |
| `src/cybersauce/discovery/inbox.py` | Use the shared `feed_links` |
| `src/cybersauce/discovery/__init__.py` | `known_source_domains(sources)` |
| `src/cybersauce/discovery/search_results.py` | **New.** The adapter: tally, filter, resolve, emit |
| `src/cybersauce/discovery/backfill.py` | **New.** One-shot replay over stored stories |
| `src/cybersauce/workers/discover.py` | `"search": 1` threshold; backfill dispatch |
| `src/cybersauce/cli.py` | `--backfill N` flag |
| `src/cybersauce/config.py` | Adapter registration; `min_sightings` default |
| `config.yaml`, `prompts/curate.md` | Config block; provenance explanation |

---

### Task 1: Store layer for sightings

**Files:**
- Modify: `src/cybersauce/store.py` (schema block ~line 114; functions after `prune_story_links` ~line 502)
- Test: `tests/test_store_v03.py`

**Interfaces:**
- Consumes: nothing from earlier tasks
- Produces:
  - `store.record_sightings(conn, fingerprint: str, sightings: list[tuple[str, str]]) -> None`
  - `store.domain_sighting_counts(conn, min_stories: int) -> list[sqlite3.Row]` — rows have `domain`, `stories`, `sample_fingerprint`
  - `store.prune_sightings(conn, retention_days: int) -> int`

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_store_v03.py`:

```python
def test_record_sightings_dedupes_per_story_and_url(conn):
    store.record_sightings(conn, "fp-1", [
        ("https://outlet.test/a?utm_source=x", "result"),
        ("https://outlet.test/a", "result"),
    ])
    rows = conn.execute("SELECT * FROM discovery_sightings").fetchall()
    assert len(rows) == 1
    assert rows[0]["domain"] == "outlet.test"


def test_record_sightings_derives_registrable_domain(conn):
    store.record_sightings(conn, "fp-1", [("https://news.bbc.co.uk/story", "citation")])
    row = conn.execute("SELECT domain, origin FROM discovery_sightings").fetchone()
    assert row["domain"] == "bbc.co.uk"
    assert row["origin"] == "citation"


def test_domain_counts_count_distinct_stories_not_rows(conn):
    """Three URLs from one story is one story, not three."""
    for path in ("a", "b", "c"):
        store.record_sightings(conn, "fp-1", [(f"https://outlet.test/{path}", "result")])
    assert store.domain_sighting_counts(conn, 2) == []
    store.record_sightings(conn, "fp-2", [("https://outlet.test/d", "result")])
    rows = store.domain_sighting_counts(conn, 2)
    assert [(r["domain"], r["stories"]) for r in rows] == [("outlet.test", 2)]


def test_domain_counts_returns_a_sample_fingerprint(conn):
    store.record_sightings(conn, "fp-alpha", [("https://outlet.test/a", "result")])
    store.record_sightings(conn, "fp-beta", [("https://outlet.test/b", "result")])
    row = store.domain_sighting_counts(conn, 2)[0]
    assert row["sample_fingerprint"] in {"fp-alpha", "fp-beta"}


def test_record_sightings_skips_urls_without_a_host(conn):
    store.record_sightings(conn, "fp-1", [("", "result"), ("not-a-url", "result")])
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 0


def test_prune_sightings_respects_retention(conn):
    store.record_sightings(conn, "fp-1", [("https://outlet.test/a", "result")])
    conn.execute("UPDATE discovery_sightings SET observed_at = '2020-01-01T00:00:00+00:00'")
    conn.commit()
    assert store.prune_sightings(conn, 90) == 1
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_store_v03.py -k sighting -v`
Expected: FAIL — `AttributeError: module 'cybersauce.store' has no attribute 'record_sightings'`

- [ ] **Step 3: Add the schema**

In `src/cybersauce/store.py`, inside the `_SCHEMA` string, immediately after the `story_links` index:

```sql
CREATE TABLE IF NOT EXISTS discovery_sightings (
    fingerprint  TEXT NOT NULL,
    url          TEXT NOT NULL,
    domain       TEXT NOT NULL,
    origin       TEXT NOT NULL,
    observed_at  TEXT NOT NULL,
    PRIMARY KEY (fingerprint, url)
);
CREATE INDEX IF NOT EXISTS idx_discovery_sightings_domain
    ON discovery_sightings (domain);
```

- [ ] **Step 4: Add the import and functions**

Add to the imports at the top of `src/cybersauce/store.py`:

```python
from cybersauce.pipeline import sourcing
```

Add after `prune_story_links`:

```python
# --- discovery sightings ------------------------------------------------------

def record_sightings(
    conn: sqlite3.Connection, fingerprint: str, sightings: list[tuple[str, str]]
) -> None:
    """Record outside-corpus URLs seen while enriching one published story.

    Idempotent per (story, url): a story citing one domain five times counts
    once. `origin` is 'result' (search) or 'citation' (attributed link).
    """
    now = _now_iso()
    with conn:
        for url, origin in sightings:
            if not url:
                continue
            normalized = _normalize_url(url)
            domain = sourcing.registrable(normalized)
            if not domain:
                continue
            conn.execute(
                "INSERT OR IGNORE INTO discovery_sightings"
                " (fingerprint, url, domain, origin, observed_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (fingerprint, normalized, domain, origin, now),
            )


def domain_sighting_counts(
    conn: sqlite3.Connection, min_stories: int
) -> list[sqlite3.Row]:
    """Domains seen across at least `min_stories` distinct published stories.

    Counting distinct fingerprints — not rows — is the point: one story that
    cites a domain repeatedly must not promote it on its own.
    """
    return conn.execute(
        "SELECT domain, COUNT(DISTINCT fingerprint) AS stories,"
        " MIN(fingerprint) AS sample_fingerprint"
        " FROM discovery_sightings GROUP BY domain"
        " HAVING COUNT(DISTINCT fingerprint) >= ?"
        " ORDER BY stories DESC, domain",
        (min_stories,),
    ).fetchall()


def prune_sightings(conn: sqlite3.Connection, retention_days: int) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    with conn:
        return conn.execute(
            "DELETE FROM discovery_sightings WHERE observed_at < ?", (cutoff,)
        ).rowcount
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `uv run pytest tests/test_store_v03.py -k sighting -v`
Expected: PASS, 6 tests

- [ ] **Step 6: Run the full suite for regressions**

Run: `uv run pytest -q`
Expected: all pass — the new import must not create a cycle (`store` already imports `pipeline.dedupe`, so `pipeline.sourcing` is safe)

- [ ] **Step 7: Commit**

```bash
git add src/cybersauce/store.py tests/test_store_v03.py
git commit -m "feat(store): discovery_sightings table and domain tally"
```

---

### Task 2: Collect sightings during enrichment

**Files:**
- Modify: `src/cybersauce/pipeline/enrich.py` (`Enrichment` ~line 110; return ~line 239)
- Test: `tests/test_enrich.py`

**Interfaces:**
- Consumes: nothing from Task 1
- Produces:
  - `enrich.Sighting` dataclass with fields `url: str`, `origin: str`
  - `Enrichment.sightings: list[Sighting]` — defaults to `[]`, so existing constructions stay valid

- [ ] **Step 1: Write the failing test**

Append to `tests/test_enrich.py`:

```python
def test_enrichment_defaults_to_no_sightings():
    e = enrich.Enrichment(headline="h", tldr="t", bullets=[],
                          best_coverage_url=None, original_source_url=None)
    assert e.sightings == []


def test_sighting_carries_url_and_origin():
    s = enrich.Sighting(url="https://outlet.test/a", origin="result")
    assert (s.url, s.origin) == ("https://outlet.test/a", "result")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_enrich.py -k sighting -v`
Expected: FAIL — `AttributeError: module 'cybersauce.pipeline.enrich' has no attribute 'Sighting'`

- [ ] **Step 3: Add the dataclass and field**

In `src/cybersauce/pipeline/enrich.py`, add above `class Enrichment`:

```python
@dataclass
class Sighting:
    """One outside-corpus URL seen while enriching a story.

    origin is 'result' (a search hit) or 'citation' (a link the fetched page
    attributed as its source). Both pools are already paywall-filtered.
    """
    url: str
    origin: str
```

Add the field to `Enrichment` (it must be last — the others are positional in existing constructions):

```python
@dataclass
class Enrichment:
    headline: str
    tldr: str
    bullets: list[str]
    best_coverage_url: str | None
    original_source_url: str | None
    sightings: list[Sighting] = field(default_factory=list)
```

`field` is already imported at the top of the module via `from dataclasses import dataclass, field`. If it is not, add it.

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_enrich.py -k sighting -v`
Expected: PASS, 2 tests

- [ ] **Step 5: Write the failing collection test**

Append to `tests/test_enrich.py`:

```python
def test_enrich_cluster_collects_sightings_from_both_pools(tmp_path, monkeypatch):
    """Search results and attributed citations both become sightings."""
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    monkeypatch.setattr(
        enrich, "synthesize",
        lambda *a, **k: '{"headline": "H", "tldr": "T", "bullets": []}')
    (tmp_path / "prompts").mkdir()
    (tmp_path / "prompts" / "enrich.md").write_text("{material}{attributions}{candidate_urls}{label}{cve_ids}")

    article = ("<p>Researchers at Acme Labs "
               "<a href='https://acme.example/report'>published an advisory</a> "
               "describing the flaw.</p>")

    def handler(request):
        if "brave.com" in str(request.url):
            return httpx.Response(200, json={"web": {"results": [
                {"url": "https://outlet.test/story", "title": "T", "description": "D"}]}})
        return httpx.Response(200, headers={"content-type": "text/html"}, text=article)

    cluster = Cluster(label="acme-breach", impact=8, kind="breach", cve_ids=[],
                      keys=["k1"], rows=[{"title": "t", "link": "https://feed.test/x",
                                          "summary": "s", "raw_html": "", "source": "Feed"}])
    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = enrich.enrich_cluster(cluster, _config(tmp_path), client)

    by_origin = {(s.url, s.origin) for s in result.sightings}
    assert ("https://outlet.test/story", "result") in by_origin
    assert ("https://acme.example/report", "citation") in by_origin


def test_paywalled_urls_never_become_sightings(tmp_path, monkeypatch):
    """Both pools are filtered upstream; sightings must inherit that."""
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    monkeypatch.setattr(
        enrich, "synthesize",
        lambda *a, **k: '{"headline": "H", "tldr": "T", "bullets": []}')
    (tmp_path / "prompts").mkdir()
    (tmp_path / "prompts" / "enrich.md").write_text("{material}{attributions}{candidate_urls}{label}{cve_ids}")

    article = ("<p>Researchers at Paywalled Times "
               "<a href='https://paywalled.test/report'>published an advisory</a> "
               "describing the flaw.</p>")

    def handler(request):
        if "brave.com" in str(request.url):
            return httpx.Response(200, json={"web": {"results": [
                {"url": "https://paywalled.test/story", "title": "T", "description": "D"}]}})
        return httpx.Response(200, headers={"content-type": "text/html"}, text=article)

    config = _config(tmp_path)
    config.paywalled_domains = ["paywalled.test"]
    cluster = Cluster(label="acme-breach", impact=8, kind="breach", cve_ids=[],
                      keys=["k1"], rows=[{"title": "t", "link": "https://feed.test/x",
                                          "summary": "s", "raw_html": "", "source": "Feed"}])
    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = enrich.enrich_cluster(cluster, config, client)

    assert all("paywalled.test" not in s.url for s in result.sightings)
```

- [ ] **Step 6: Run it to verify it fails**

Run: `uv run pytest tests/test_enrich.py::test_enrich_cluster_collects_sightings_from_both_pools -v`
Expected: FAIL — `result.sightings` is `[]`

- [ ] **Step 7: Collect the sightings**

In `enrich_cluster`, immediately before the `return Enrichment(...)` statement:

```python
        # Both pools are already paywall-filtered above; recording them is
        # free — discovery pays for no extra network calls.
        sightings = [Sighting(url=r.url, origin="result") for r in results]
        sightings += [Sighting(url=c.url, origin="citation") for c in attributions]
```

Then add the field to the return:

```python
        return Enrichment(
            headline=headline.strip(),
            tldr=tldr.strip(),
            bullets=bullets,
            best_coverage_url=coverage,
            original_source_url=original,
            sightings=sightings,
        )
```

- [ ] **Step 8: Run tests to verify they pass**

Run: `uv run pytest tests/test_enrich.py -v`
Expected: PASS, all tests in the file

- [ ] **Step 9: Commit**

```bash
git add src/cybersauce/pipeline/enrich.py tests/test_enrich.py
git commit -m "feat(enrich): collect search results and citations as sightings"
```

---

### Task 3: Persist sightings and prune them

**Files:**
- Modify: `src/cybersauce/pipeline/stories.py:108`
- Modify: `src/cybersauce/workers/report.py:344`
- Test: `tests/test_stories.py`

**Interfaces:**
- Consumes: `store.record_sightings` (Task 1), `Enrichment.sightings` (Task 2)
- Produces: nothing new — wiring only

- [ ] **Step 1: Write the failing test**

Append to `tests/test_stories.py`:

```python
def test_record_published_persists_sightings_under_the_story_fingerprint(conn):
    from cybersauce.pipeline.enrich import Enrichment, Sighting
    from cybersauce.pipeline.triage import Cluster

    cluster = Cluster(label="acme-breach", impact=8, kind="breach",
                      cve_ids=["CVE-2026-1"], keys=["k1"],
                      rows=[{"link": "https://feed.test/x"}])
    enrichment = Enrichment(
        headline="H", tldr="T", bullets=[],
        best_coverage_url=None, original_source_url=None,
        sightings=[Sighting(url="https://outlet.test/a", origin="result")])

    stories.record_published(conn, [cluster], {"acme-breach": enrichment})

    row = conn.execute("SELECT fingerprint, domain FROM discovery_sightings").fetchone()
    assert row["fingerprint"] == stories.fingerprint("acme-breach", ["CVE-2026-1"])
    assert row["domain"] == "outlet.test"


def test_record_published_without_enrichment_records_no_sightings(conn):
    from cybersauce.pipeline.triage import Cluster

    cluster = Cluster(label="quiet-story", impact=5, kind="other", cve_ids=[],
                      keys=["k1"], rows=[{"link": "https://feed.test/x"}])
    stories.record_published(conn, [cluster], {})
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_stories.py -k sighting -v`
Expected: FAIL — zero rows in `discovery_sightings`

- [ ] **Step 3: Record sightings in `record_published`**

In `src/cybersauce/pipeline/stories.py`, inside the `for cluster in clusters:` loop, after the existing `store.record_story_links(conn, fp, links)` call:

```python
        if enrichment is not None and enrichment.sightings:
            store.record_sightings(
                conn, fp, [(s.url, s.origin) for s in enrichment.sightings]
            )
```

This is the right insertion point rather than `report.py`: `fp` is already computed here, and the sightings ledger then shares the fingerprint identity with `story_links` by construction.

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_stories.py -k sighting -v`
Expected: PASS, 2 tests

The spec also asks that a dry run write no sightings. That needs no test of its
own: `record_published` is only reachable from the post-succeeded branch of
`report._run_locked`, which a dry run never enters. Note this rather than
asserting it through a full report-worker fixture.

- [ ] **Step 5: Add the prune call**

In `src/cybersauce/workers/report.py`, directly after the existing `store.prune_story_links(conn, config.stories_retention_days)` line:

```python
        # 90 days, not stories_retention_days: a sighting's value is
        # cumulative, unlike a story link, which is worthless once stale.
        store.prune_sightings(conn, config.items_retention_days)
```

- [ ] **Step 6: Run the full suite**

Run: `uv run pytest -q`
Expected: all pass

- [ ] **Step 7: Commit**

```bash
git add src/cybersauce/pipeline/stories.py src/cybersauce/workers/report.py tests/test_stories.py
git commit -m "feat(report): persist and prune discovery sightings"
```

---

### Task 4: Shared feed-link extraction

**Files:**
- Create: `src/cybersauce/discovery/feeds.py`
- Modify: `src/cybersauce/discovery/inbox.py:96-104`
- Test: `tests/test_inbox.py`

**Interfaces:**
- Consumes: nothing from earlier tasks
- Produces: `feeds.feed_links(soup: BeautifulSoup, base_url: str) -> list[str]` — absolute, de-duplicated, order-preserving

Extracted as a pure function so the new adapter can reuse the parsing without inheriting inbox's fetch and error handling — the adapter needs HTTP status codes for its transient/permanent split, which inbox does not.

- [ ] **Step 1: Write the failing test**

Append to `tests/test_inbox.py`:

```python
def test_feed_links_absolutizes_and_dedupes():
    from bs4 import BeautifulSoup
    from cybersauce.discovery.feeds import feed_links

    html = """
      <link rel="alternate" type="application/rss+xml" href="/feed">
      <link rel="alternate" type="application/rss+xml" href="/feed">
      <link rel="alternate" type="application/atom+xml" href="https://o.test/atom">
      <link rel="alternate" type="text/html" href="/not-a-feed">
    """
    soup = BeautifulSoup(html, "html.parser")
    assert feed_links(soup, "https://o.test/blog/post") == [
        "https://o.test/feed", "https://o.test/atom",
    ]
```

- [ ] **Step 2: Run it to verify it fails**

Run: `uv run pytest tests/test_inbox.py::test_feed_links_absolutizes_and_dedupes -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'cybersauce.discovery.feeds'`

- [ ] **Step 3: Create the module**

Create `src/cybersauce/discovery/feeds.py`:

```python
"""Feed-link extraction shared by the discovery adapters.

Pure parsing, no network: callers own the fetch and its error handling. The
inbox adapter treats any fetch failure alike; search_results needs the status
code to tell a permanently dead domain from a rate-limited one.
"""
from __future__ import annotations

from urllib.parse import urljoin

from bs4 import BeautifulSoup


def feed_links(soup: BeautifulSoup, base_url: str) -> list[str]:
    """Advertised RSS/Atom feed URLs on a page, absolute and de-duplicated."""
    out: list[str] = []
    seen: set[str] = set()
    for link in soup.find_all("link", rel="alternate"):
        type_ = link.get("type") or ""
        href = link.get("href") or ""
        if not href or not ("rss" in type_ or "atom" in type_):
            continue
        url = urljoin(base_url, href)
        if url.lower() in seen:
            continue
        seen.add(url.lower())
        out.append(url)
    return out
```

- [ ] **Step 4: Run it to verify it passes**

Run: `uv run pytest tests/test_inbox.py::test_feed_links_absolutizes_and_dedupes -v`
Expected: PASS

- [ ] **Step 5: Use it from inbox**

In `src/cybersauce/discovery/inbox.py`, add the import:

```python
from cybersauce.discovery.feeds import feed_links
```

Replace the feed-harvesting loop in `_autodiscover` (the `for link in soup.find_all("link", rel="alternate"):` block and its `seen_urls` bookkeeping) with:

```python
    for feed_url in feed_links(soup, url):
        observations.append(_ob("rss", _domain(url), feed_url, drop_text))
```

Delete the now-unused `seen_urls` variable. Leave the `rel=me` loop below untouched.

- [ ] **Step 6: Run the inbox suite for regressions**

Run: `uv run pytest tests/test_inbox.py -v`
Expected: all pass — behavior is unchanged, this is a pure extraction

- [ ] **Step 7: Commit**

```bash
git add src/cybersauce/discovery/feeds.py src/cybersauce/discovery/inbox.py tests/test_inbox.py
git commit -m "refactor(discovery): extract shared feed_links helper"
```

---

### Task 5: The `search_results` adapter

**Files:**
- Create: `src/cybersauce/discovery/search_results.py`
- Modify: `src/cybersauce/discovery/__init__.py` (add `known_source_domains`; register the module for import side effect)
- Modify: `src/cybersauce/config.py:29` (`KNOWN_ADAPTERS`, `_DEFAULT_DISCOVERY`)
- Modify: `src/cybersauce/workers/discover.py:97` (thresholds dict)
- Modify: `config.yaml`, `prompts/curate.md`
- Test: `tests/test_discovery.py`

**Interfaces:**
- Consumes: `store.domain_sighting_counts` (Task 1), `feeds.feed_links` (Task 4)
- Produces:
  - `discovery.known_source_domains(sources: list[Source]) -> set[str]`
  - `search_results.resolve_feed(domain: str, client) -> tuple[str | None, bool]` — `(feed_url, permanent)`
  - adapter registered as `"search_results"`, emitting `Observation(kind="rss", provenance="search")`

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_discovery.py`:

```python
import pytest

from cybersauce.discovery import known_source_domains


def _sight(conn, domain, stories):
    for i in range(stories):
        store.record_sightings(conn, f"fp-{domain}-{i}",
                               [(f"https://{domain}/story{i}", "result")])


def _search_config(**block):
    base = {"enabled": True, "min_stories": 2, "resolve_retry_hours": 24,
            "blocked_domains": ["github.com"]}
    base.update(block)
    return make_config(discovery={
        "link_extraction": {"enabled": False},
        "inbox": {"enabled": False},
        "search_results": base,
    })


def _ctx(conn, config, handler, sources=None, scratch=None):
    return DiscoveryContext(
        config=config, sources=sources or [], conn=conn,
        client=make_client(handler), scratch=scratch if scratch is not None else {})


FEED_PAGE = ('<link rel="alternate" type="application/rss+xml" href="/feed">')


def test_known_source_domains_uses_registrable_form():
    sources = [
        Source(name="A", type="rss", url="https://www.bleepingcomputer.com/feed"),
        Source(name="B", type="rss", url="https://news.bbc.co.uk/rss", enabled=False),
    ]
    assert known_source_domains(sources) == {"bleepingcomputer.com", "bbc.co.uk"}


@pytest.mark.asyncio
async def test_below_threshold_emits_nothing(conn):
    _sight(conn, "outlet.test", 1)
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text=FEED_PAGE))
    assert await ADAPTERS["search_results"](ctx) == []


@pytest.mark.asyncio
async def test_at_threshold_emits_a_resolved_feed_observation(conn):
    _sight(conn, "outlet.test", 2)
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text=FEED_PAGE))
    obs = await ADAPTERS["search_results"](ctx)
    assert len(obs) == 1
    assert obs[0].url == "https://outlet.test/feed"
    assert obs[0].kind == "rss"
    assert obs[0].provenance == "search"
    assert "covered 2 of our stories" in obs[0].evidence


@pytest.mark.asyncio
async def test_blocked_domain_is_never_fetched(conn):
    _sight(conn, "github.com", 5)
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, text=FEED_PAGE)

    ctx = _ctx(conn, _search_config(), handler)
    assert await ADAPTERS["search_results"](ctx) == []
    assert calls == []


@pytest.mark.asyncio
async def test_existing_source_domain_is_skipped(conn):
    _sight(conn, "outlet.test", 3)
    sources = [Source(name="A", type="rss", url="https://outlet.test/rss")]
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text=FEED_PAGE),
               sources=sources)
    assert await ADAPTERS["search_results"](ctx) == []


@pytest.mark.asyncio
async def test_resolution_is_cached_so_a_domain_is_fetched_once(conn):
    _sight(conn, "outlet.test", 2)
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, text=FEED_PAGE)

    scratch = {}
    config = _search_config()
    assert len(await ADAPTERS["search_results"](_ctx(conn, config, handler, scratch=scratch))) == 1
    assert await ADAPTERS["search_results"](_ctx(conn, config, handler, scratch=scratch)) == []
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_permanent_failure_is_not_retried(conn):
    _sight(conn, "dead.test", 2)
    scratch = {}
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(404), scratch=scratch)
    assert await ADAPTERS["search_results"](ctx) == []
    assert scratch["resolved"]["dead.test"] == {"feed": None}


@pytest.mark.asyncio
async def test_transient_failure_records_a_retry_deadline(conn):
    _sight(conn, "busy.test", 2)
    scratch = {}
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(429), scratch=scratch)
    assert await ADAPTERS["search_results"](ctx) == []
    assert scratch["resolved"]["busy.test"]["feed"] is None
    assert "retry_after" in scratch["resolved"]["busy.test"]


@pytest.mark.asyncio
async def test_page_without_a_feed_is_permanent(conn):
    _sight(conn, "nofeed.test", 2)
    scratch = {}
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text="<p>hi</p>"),
               scratch=scratch)
    assert await ADAPTERS["search_results"](ctx) == []
    assert scratch["resolved"]["nofeed.test"] == {"feed": None}


@pytest.mark.asyncio
async def test_dry_run_does_not_write_scratch(conn):
    _sight(conn, "outlet.test", 2)
    scratch = {}
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text=FEED_PAGE),
               scratch=scratch)
    ctx.dry_run = True
    assert len(await ADAPTERS["search_results"](ctx)) == 1
    assert scratch.get("resolved", {}) == {}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/test_discovery.py -k "search_results or known_source_domains" -v`
Expected: FAIL — `KeyError: 'search_results'` and `ImportError` for `known_source_domains`

- [ ] **Step 3: Add `known_source_domains`**

In `src/cybersauce/discovery/__init__.py`, add the import at the top:

```python
from cybersauce.pipeline import sourcing
```

And after `known_source_urls`:

```python
def known_source_domains(sources: list[Source]) -> set[str]:
    """Registrable domains already represented in the source list.

    Uses every source, not just enabled ones: a disabled source is a decision
    already made, and re-proposing it is noise.
    """
    return {sourcing.registrable(s.url) for s in sources if s.url} - {""}
```

- [ ] **Step 4: Create the adapter**

Create `src/cybersauce/discovery/search_results.py`:

```python
"""search_results adapter: propose sources from domains that independently
covered stories we published.

Enrichment already queries the web per publishable story and harvests
attributed citations from the pages it fetches; report records both as
sightings. This adapter tallies them by registrable domain and proposes any
domain seen across `min_stories` distinct published stories, resolving it to a
feed before emitting an Observation.

Counting happens here rather than in promote_candidates, so this provenance
promotes at threshold 1 — the pattern inbox already uses.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
from bs4 import BeautifulSoup

from cybersauce import store
from cybersauce.discovery import DiscoveryContext, adapter, known_source_domains
from cybersauce.discovery.feeds import feed_links
from cybersauce.models import Observation

DEFAULT_MIN_STORIES = 3
DEFAULT_RETRY_HOURS = 24

# Domains where "follow this domain's feed" is impossible or meaningless.
# A blocklist of non-publishers, not an allowlist of approved outlets —
# sourcing.py documents why domain tiering was rejected. General-news outlets
# are deliberately absent: prompts/curate.md already rejects them on the merits.
DEFAULT_BLOCKED = [
    "first.org", "cve.org", "mitre.org", "nist.gov",
    "github.com", "gitlab.com", "huggingface.co",
    "medium.com", "web.archive.org", "archive.ph", "wikipedia.org",
    "youtube.com", "youtu.be", "redd.it", "x.com",
]


async def resolve_feed(
    domain: str, client: httpx.AsyncClient
) -> tuple[str | None, bool]:
    """Resolve a domain to its advertised feed.

    Returns (feed_url, permanent). `permanent` False means the failure was
    plausibly transient and the domain should be retried later; True means
    never retry. Mirrors curate._fetch_failure_verdict's split.
    """
    try:
        resp = await client.get(f"https://{domain}", timeout=10)
        resp.raise_for_status()
    except httpx.HTTPStatusError as e:
        code = e.response.status_code
        return None, (400 <= code < 500 and code != 429)
    except Exception:
        return None, False  # timeout, DNS, connection reset — try again later
    feeds = feed_links(BeautifulSoup(resp.text, "html.parser"), str(resp.url))
    if not feeds:
        return None, True  # fetched fine, simply advertises no feed
    return feeds[0], True


def _should_skip(entry: dict, now: datetime) -> bool:
    """True when a cached resolution means we must not fetch again now."""
    if entry.get("feed"):
        return True  # already resolved and proposed
    retry_after = entry.get("retry_after")
    if not retry_after:
        return True  # permanently dead
    return now < datetime.fromisoformat(retry_after)


@adapter("search_results")
async def run(ctx: DiscoveryContext) -> list[Observation]:
    block = ctx.config.discovery.get("search_results", {})
    min_stories = int(block.get("min_stories", DEFAULT_MIN_STORIES))
    retry_hours = int(block.get("resolve_retry_hours", DEFAULT_RETRY_HOURS))
    blocked = {d.lower() for d in block.get("blocked_domains", DEFAULT_BLOCKED)}
    known = known_source_domains(ctx.sources)
    resolved: dict = ctx.scratch.setdefault("resolved", {})
    now = datetime.now(timezone.utc)

    observations: list[Observation] = []
    for row in store.domain_sighting_counts(ctx.conn, min_stories):
        domain = row["domain"]
        if domain in blocked or domain in known:
            continue
        entry = resolved.get(domain)
        if entry is not None and _should_skip(entry, now):
            continue

        feed, permanent = await resolve_feed(domain, ctx.client)
        record: dict = {"feed": feed}
        if feed is None and not permanent:
            record["retry_after"] = (now + timedelta(hours=retry_hours)).isoformat()
        if not ctx.dry_run:
            resolved[domain] = record
        if feed is None:
            continue

        observations.append(
            Observation(
                kind="rss",
                handle=domain,
                url=feed,
                provenance="search",
                evidence=(
                    f'covered {row["stories"]} of our stories'
                    f' (e.g. "{row["sample_fingerprint"]}")'
                ),
            )
        )
    return observations
```

- [ ] **Step 5: Register the module for import**

At the bottom of `src/cybersauce/discovery/__init__.py`, extend the side-effect import:

```python
from cybersauce.discovery import inbox, link_extraction, search_results  # noqa: E402,F401
```

- [ ] **Step 6: Register the adapter name in config**

In `src/cybersauce/config.py`:

```python
KNOWN_ADAPTERS = {"link_extraction", "inbox", "search_results"}
```

And in `_DEFAULT_DISCOVERY`:

```python
_DEFAULT_DISCOVERY = {
    "link_extraction": {"enabled": True, "min_sightings": 2},
    "inbox": {"enabled": True},
    "search_results": {
        "enabled": True,
        "min_stories": 3,
        "resolve_retry_hours": 24,
    },
}
```

- [ ] **Step 7: Add the promotion threshold**

In `src/cybersauce/workers/discover.py`, extend the thresholds dict:

```python
    thresholds = {
        "link": int(config.discovery.get("link_extraction", {}).get("min_sightings", 2)),
        "inbox": 1,   # user-vouched: promote immediately
        "search": 1,  # the adapter already applied min_stories
    }
```

Without this line the adapter runs, creates candidates, and nothing ever promotes.

- [ ] **Step 8: Run tests to verify they pass**

Run: `uv run pytest tests/test_discovery.py -v`
Expected: PASS, including the 10 new tests

- [ ] **Step 9: Add the config block**

In `config.yaml`, inside `discovery:`, after the `inbox:` block:

```yaml
  search_results:
    enabled: true
    min_stories: 3          # distinct published stories before proposing a domain
    resolve_retry_hours: 24 # backoff after a transient resolution failure
    blocked_domains:        # non-publishers: reference data, code hosts, platforms
      - first.org
      - cve.org
      - mitre.org
      - nist.gov
      - github.com
      - gitlab.com
      - huggingface.co
      - medium.com
      - web.archive.org
      - archive.ph
      - wikipedia.org
      - youtube.com
      - youtu.be
      - redd.it
      - x.com
```

- [ ] **Step 10: Explain the provenance to the curator**

In `prompts/curate.md`, after the line beginning `- Provenance "inbox" means`:

```
- Provenance "search" means this domain independently covered several stories we published — evidence it is active on our beat, but not evidence of quality; judge it on the metrics.
```

- [ ] **Step 11: Run the full suite**

Run: `uv run pytest -q`
Expected: all pass

- [ ] **Step 12: Verify config loads against the real file**

Run: `uv run python -c "from pathlib import Path; from cybersauce.config import load_config; print(load_config(Path('.')).discovery['search_results'])"`
Expected: the dict with `min_stories: 3` and the 15 blocked domains

- [ ] **Step 13: Commit**

```bash
git add src/cybersauce/discovery/ src/cybersauce/config.py src/cybersauce/workers/discover.py config.yaml prompts/curate.md tests/test_discovery.py
git commit -m "feat(discovery): search_results adapter proposing domains by story recurrence"
```

---

### Task 6: Lower `link_extraction.min_sightings` to 1

**Files:**
- Modify: `config.yaml:27`
- Modify: `src/cybersauce/config.py` (`_DEFAULT_DISCOVERY`)
- Test: `tests/test_config.py:117`

**Interfaces:**
- Consumes: nothing
- Produces: nothing — a policy change, deliberately its own commit so it can be reverted independently

Rationale, per the spec: the threshold of 2 is unreachable at ~2 observations/month, its only present effect is stranding six candidates at `seen`, and its corroboration property was already weak because `COUNT(DISTINCT evidence)` counts distinct articles rather than distinct sources. `curate` is the real filter and `curation.max_per_run` caps the spend.

- [ ] **Step 1: Update the failing assertion**

In `tests/test_config.py`, change line 117:

```python
    assert cfg.discovery["link_extraction"]["min_sightings"] == 1
```

Leave the test at line 127-131 alone — it overrides the value explicitly to 3 and asserts the override, which is still correct.

- [ ] **Step 2: Run it to verify it fails**

Run: `uv run pytest tests/test_config.py -k min_sightings -v`
Expected: FAIL — `assert 2 == 1`

- [ ] **Step 3: Change the default**

In `src/cybersauce/config.py`, `_DEFAULT_DISCOVERY`:

```python
    "link_extraction": {"enabled": True, "min_sightings": 1},
```

- [ ] **Step 4: Change the shipped config**

In `config.yaml`:

```yaml
  link_extraction:
    enabled: true
    min_sightings: 1        # one citing article proposes; curate is the filter
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `uv run pytest tests/test_config.py -v`
Expected: PASS

- [ ] **Step 6: Run the full suite**

Run: `uv run pytest -q`
Expected: all pass. `tests/conftest.py` pins `min_sightings: 2` in `make_config`, which existing discovery tests rely on — leave it, those tests exercise threshold behavior directly rather than the shipped default.

- [ ] **Step 7: Commit**

```bash
git add config.yaml src/cybersauce/config.py tests/test_config.py
git commit -m "feat(discovery): lower link_extraction min_sightings to 1

Unreachable at current volume: ~2 observations/month against a 90-day
window, stranding all six candidates at 'seen'. Its corroboration property
was already weak — COUNT(DISTINCT evidence) counts distinct articles, so
two posts from one source satisfied it. curate is the real filter and
curation.max_per_run caps the spend."
```

---

### Task 7: One-shot backfill

**Files:**
- Modify: `src/cybersauce/pipeline/websearch.py:21-33` (add `freshness` parameter)
- Modify: `src/cybersauce/store.py` (add `recent_stories`)
- Create: `src/cybersauce/discovery/backfill.py`
- Modify: `src/cybersauce/cli.py:66-69` (the `discover` subparser), `src/cybersauce/workers/discover.py`
- Test: `tests/test_websearch.py`, `tests/test_discovery.py`

**Interfaces:**
- Consumes: `store.record_sightings` (Task 1)
- Produces:
  - `websearch.search(query, client, count=5, freshness="pw")`
  - `store.recent_stories(conn, limit: int) -> list[sqlite3.Row]`
  - `backfill.run(conn, config, limit: int, sleep=time.sleep) -> int` — returns stories processed

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_websearch.py`:

```python
def test_search_defaults_to_past_week(monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    seen = {}

    def handler(request):
        seen["freshness"] = request.url.params.get("freshness")
        return httpx.Response(200, json={"web": {"results": []}})

    websearch.search("q", httpx.Client(transport=httpx.MockTransport(handler)))
    assert seen["freshness"] == "pw"


def test_search_accepts_a_wider_freshness(monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    seen = {}

    def handler(request):
        seen["freshness"] = request.url.params.get("freshness")
        return httpx.Response(200, json={"web": {"results": []}})

    websearch.search("q", httpx.Client(transport=httpx.MockTransport(handler)),
                     freshness="pm")
    assert seen["freshness"] == "pm"
```

Append to `tests/test_discovery.py`:

```python
@pytest.mark.asyncio
async def test_backfill_records_sightings_and_is_idempotent(conn, monkeypatch):
    from cybersauce.discovery import backfill

    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    store.upsert_story(conn, "acme-breach", "acme-breach", [])
    calls = []

    def handler(request):
        calls.append(request.url.params.get("q"))
        return httpx.Response(200, json={"web": {"results": [
            {"url": "https://outlet.test/story", "title": "T", "description": "D"}]}})

    config = make_config(paywalled_domains=[])
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(backfill, "_client",
                        lambda: httpx.Client(transport=transport))

    assert backfill.run(conn, config, limit=10, sleep=lambda s: None) == 1
    assert calls == ["acme breach"]
    rows = conn.execute("SELECT domain, origin FROM discovery_sightings").fetchall()
    assert [(r["domain"], r["origin"]) for r in rows] == [("outlet.test", "result")]

    backfill.run(conn, config, limit=10, sleep=lambda s: None)
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 1


@pytest.mark.asyncio
async def test_backfill_respects_the_limit(conn, monkeypatch):
    from cybersauce.discovery import backfill

    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    for i in range(5):
        store.upsert_story(conn, f"story-{i}", f"story-{i}", [])
    calls = []

    def handler(request):
        calls.append(request.url.params.get("q"))
        return httpx.Response(200, json={"web": {"results": []}})

    monkeypatch.setattr(backfill, "_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    assert backfill.run(conn, make_config(paywalled_domains=[]), limit=2,
                        sleep=lambda s: None) == 2
    assert len(calls) == 2
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/test_websearch.py -k freshness tests/test_discovery.py -k backfill -v`
Expected: FAIL — `TypeError: search() got an unexpected keyword argument 'freshness'` and `ImportError` for `backfill`

- [ ] **Step 3: Add the freshness parameter**

In `src/cybersauce/pipeline/websearch.py`:

```python
def search(
    query: str, client: httpx.Client, count: int = 5, freshness: str = "pw"
) -> list[SearchResult]:
    """Best-effort: no key or any failure returns [] (enrichment degrades).

    `freshness` is Brave's recency filter — 'pw' (past week) for the live path,
    widened by the backfill, which replays stories older than a week.
    """
```

and in the `params` dict, replace `"freshness": "pw"` with `"freshness": freshness`.

- [ ] **Step 4: Add `recent_stories`**

In `src/cybersauce/store.py`, after `prune_sightings`:

```python
def recent_stories(conn: sqlite3.Connection, limit: int) -> list[sqlite3.Row]:
    """Most recently first-reported stories, newest first."""
    return conn.execute(
        "SELECT fingerprint, headline, cve_ids FROM stories"
        " ORDER BY first_reported DESC LIMIT ?",
        (limit,),
    ).fetchall()
```

- [ ] **Step 5: Create the backfill module**

Create `src/cybersauce/discovery/backfill.py`:

```python
"""One-shot backfill: replay searches over already-published stories.

The live enrichment path discards its search results, so a fresh install has
no sightings and the search_results adapter has nothing to tally. This primes
it from the stories table. Not part of any cron — run once by hand.
"""
from __future__ import annotations

import json
import sqlite3
import time

import httpx

from cybersauce import store
from cybersauce.models import Config
from cybersauce.pipeline import websearch

# Brave's free tier is roughly one query per second.
SLEEP_SECONDS = 1.0

# The live path uses 'pw' (past week). Replaying stories older than that under
# the same filter would return nothing — this is the whole reason backfill
# cannot simply call the live code path.
BACKFILL_FRESHNESS = "pm"


def _client() -> httpx.Client:
    return httpx.Client(follow_redirects=True)


def run(
    conn: sqlite3.Connection, config: Config, limit: int, sleep=time.sleep
) -> int:
    """Replay searches for the `limit` most recent stories. Returns the count
    processed. Idempotent: sightings insert-or-ignore per (story, url)."""
    rows = store.recent_stories(conn, limit)
    processed = 0
    with _client() as client:
        for row in rows:
            query = row["headline"].replace("-", " ")
            cve_ids = json.loads(row["cve_ids"] or "[]")
            if cve_ids:
                query += " " + " ".join(cve_ids)
            results = websearch.strip_paywalled(
                websearch.search(query, client, freshness=BACKFILL_FRESHNESS),
                config.paywalled_domains,
            )
            store.record_sightings(
                conn, row["fingerprint"], [(r.url, "result") for r in results]
            )
            processed += 1
            print(f"  {row['fingerprint']}: {len(results)} result(s)")
            sleep(SLEEP_SECONDS)
    return processed
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `uv run pytest tests/test_websearch.py tests/test_discovery.py -v`
Expected: PASS

- [ ] **Step 7: Wire the CLI flag**

In `src/cybersauce/cli.py`, on the `discover` subparser:

```python
    discover_p.add_argument(
        "--backfill", type=int, metavar="N", default=None,
        help="one-shot: replay searches over the N most recent stories, then exit",
    )
```

In `src/cybersauce/cli.py`, change the `discover` dispatch:

```python
        if args.command == "discover":
            return discover_worker.run(
                sources, config, conn, dry_run=args.dry_run, backfill=args.backfill
            )
```

- [ ] **Step 8: Dispatch in the worker**

In `src/cybersauce/workers/discover.py`, change the `run` signature and add the branch at the top of `run`, before the lock is acquired:

```python
def run(
    sources: list[Source],
    config: Config,
    conn: sqlite3.Connection,
    dry_run: bool = False,
    backfill: int | None = None,
) -> int:
    if backfill is not None:
        from cybersauce.discovery import backfill as backfill_mod

        count = backfill_mod.run(conn, config, backfill)
        print(f"backfilled {count} story/stories")
        return EXIT_OK
    if not runlock.acquire(conn, "discover"):
```

Backfill exits before the run lock deliberately: it is a manual operation that must not be blocked by, or block, the 6-minute cron.

- [ ] **Step 9: Verify the CLI wiring end to end**

Run: `uv run cybersauce discover --backfill 0`
Expected: `backfilled 0 story/stories` — proves the flag parses and dispatches without spending any API calls

- [ ] **Step 10: Run the full suite**

Run: `uv run pytest -q`
Expected: all pass

- [ ] **Step 11: Commit**

```bash
git add src/cybersauce/discovery/backfill.py src/cybersauce/store.py src/cybersauce/pipeline/websearch.py src/cybersauce/cli.py src/cybersauce/workers/discover.py tests/test_websearch.py tests/test_discovery.py
git commit -m "feat(discovery): one-shot backfill priming sightings from stored stories"
```

---

## Post-implementation verification

Not a task — run these by hand after Task 7, against the real database.

- [ ] **Confirm the adapter is registered and enabled**

```bash
uv run cybersauce discover --dry-run
```
Expected: output includes `search_results: 0 observation(s)` (zero is correct — no sightings recorded yet)

- [ ] **Prime with a small backfill and inspect before going wider**

```bash
uv run cybersauce discover --backfill 25
```
Expected: 25 lines of `<fingerprint>: N result(s)`, taking ~25 seconds

- [ ] **Inspect what crossed, before letting it propose**

```bash
uv run python -c "from pathlib import Path; from cybersauce import store; conn = store.connect(Path('.')); [print(dict(r)) for r in store.domain_sighting_counts(conn, 2)]"
```

Read the list. If it is dominated by domains that should have been blocked, extend `blocked_domains` in `config.yaml` before running `discover` for real.

- [ ] **Run discovery and review the candidates**

```bash
uv run cybersauce discover
uv run cybersauce candidates list
```

Note this run will also promote the six stranded `link` candidates from Task 6.

- [ ] **Curate, then use the gate**

```bash
uv run cybersauce curate --dry-run
```

Dry-run first: it prints metrics and verdicts without persisting or posting to Slack. Expect most of the six legacy candidates to be rejected (two are X handles unusable with nitter disabled, one is a STIX XML file). That is the gate working, not a failure.
