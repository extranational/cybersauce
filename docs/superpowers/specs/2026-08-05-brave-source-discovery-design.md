# Search-derived source discovery

Date: 2026-08-05
Status: design approved

## Problem

The source list has never grown. It has been 84 entries (66 active) since the
roster was written by hand, and no candidate has ever reached the human gate.

Discovery runs constantly and finds nothing:

```
4,009 discover runs since 2026-07-15, essentially all logging
  {"observations": {"link_extraction": 0, "inbox": 0}, "promoted": 0}

4,626 vetted items  ->  6 observations  ->  6 candidates
  all 6 status='seen', 0 promoted, 0 curated, 0 accepted
```

**The loop is closed.** `link_extraction` reads `select_vetted_since` — the
items table — which is produced by the current 66 sources. The system can only
discover things its existing sources already point at.

**And those sources point at almost nothing.** `raw_html` is the RSS teaser
(`rss.py:27` sets it from `entry.summary`), not the article body. 4,093 of
4,626 items carry under 1KB of it; only 1,328 contain markup at all. The three
shapes the extractor recognizes are correspondingly absent:

| shape | occurrences in 4,626 items |
|---|---|
| `x.com` / `twitter.com` handle | **2** (both from one source) |
| `reddit.com/r/*` | 326, of which 325 are self-links correctly suppressed |
| `<link rel=alternate>` feed | 0 — that is a page-`<head>` construct, absent from feed summaries |

**The threshold is therefore unreachable.** `min_sightings: 2` requires the same
URL cited by two distinct articles. At roughly two link observations per month,
a repeat before the 90-day prune is effectively impossible. All six candidates
sit at exactly one sighting.

Aggregating harder does not rescue it. Counting every cited domain across the
corpus yields 344 uncaptured domains; applying the existing `BYLINE_RATIO`
heuristic removes only 14, and requiring citation by two distinct sources leaves
37 — of which the top entries are mainstream press cited as corroboration
(nytimes, reuters, theguardian, techcrunch) plus noise (`youtu.be`,
`en.wikipedia.org`, `archive.ph`). Roughly six are plausible sources.
Citation-in-a-teaser is a weak signal regardless of aggregation.

## The unused signal

Enrichment already reaches outside the corpus and discards what it finds.

`enrich_cluster` (`enrich.py:132`) issues a Brave query per publishable story —
the triage label plus its CVE ids, `count=5`, `freshness=pw`, paywalled domains
stripped — then fetches up to five pages and harvests attributed citation links
via `sourcing.source_candidates`. Both pools are consumed by the enrichment LLM
and dropped. Nothing is persisted: `story_links` records only URLs a digest
actually published, pruned at 7 days.

This is a better discovery signal than anything in the corpus, for a structural
reason: the query is the relevance filter. A domain returned for
`sonicwall sma1000 zero day CVE-2026-15409` is a security publisher by
construction, whereas a domain in a teaser is whatever the author hyperlinked.

Three channels can carry outside information into the system. Their status:

| channel | reaches outside? | status |
|---|---|---|
| `link_extraction` | no — only what sources cite | running, ~2 observations/month |
| `inbox` | yes — operator, manual | never used, zero drops |
| Brave enrichment | yes — open web | running, results discarded |

## Design

A new discovery adapter consumes what enrichment already sees.

```
report run
  enrich_cluster()   collects (url, origin) while building `results`
                     and `attributions` — no new network calls
        | returned on Enrichment.sightings
        v
  report.py          fp = stories.fingerprint(label, cve_ids)
                     store.record_sightings(conn, fp, sightings)
        v
  discovery_sightings                      accumulates across runs

discover run (separate cron)
  search_results adapter
        | SELECT domain, COUNT(DISTINCT fingerprint) n
        |   FROM discovery_sightings GROUP BY domain HAVING n >= min_stories
        v
    for each crosser not blocked / resolved / already a source:
        autodiscover feed  ->  Observation(kind='rss', provenance='search')
        v
  screen -> merge -> promote(threshold 1) -> curate -> human gate
```

`enrich` keeps no database dependency: sightings travel up on the return value,
and `report` — which already holds `conn` — persists them. Only `discover`
creates Observations, so the existing boundary holds and every URL still passes
the security screen.

### Data model

```sql
CREATE TABLE IF NOT EXISTS discovery_sightings (
    fingerprint  TEXT NOT NULL,   -- stories.fingerprint(label, cve_ids)
    url          TEXT NOT NULL,   -- normalized per dedupe rules
    domain       TEXT NOT NULL,   -- sourcing.registrable(url)
    origin       TEXT NOT NULL,   -- 'result' (Brave) | 'citation' (attributed link)
    observed_at  TEXT NOT NULL,
    PRIMARY KEY (fingerprint, url)
);
CREATE INDEX IF NOT EXISTS idx_discovery_sightings_domain
    ON discovery_sightings (domain);
```

The primary key is the dedup: one story citing a domain five times records once.
`domain` is denormalized so the tally is a plain indexed `GROUP BY`.

`sourcing.registrable()` is the domain function, not `link_extraction._domain()`
— it handles multi-part suffixes (`co.uk`, `com.au`) correctly.

Retention: pruned at `items_retention_days` (90) alongside the existing
`prune_story_links` call — deliberately far longer than `stories_retention_days`
(7), because a threshold counting distinct stories needs many stories to have
accumulated before it can fire.

Ninety days is a floor, not a ceiling on the signal: unlike `story_links`, which
exists to suppress re-linking and is worthless once stale, a sighting's value is
cumulative. If domains prove to cross the threshold slowly in practice, this
retention is the first knob to raise.

### Why the threshold means more here

`promote_candidates` counts `COUNT(DISTINCT evidence)`. For `link_extraction`,
evidence is `"linked from <article url>"`, so two articles from the *same*
source satisfy the threshold — it does not verify independent corroboration.

Here the unit is the story fingerprint, so the count answers "how many distinct
published stories did this domain turn up in." A single prolific outlet cannot
inflate it.

Counting happens in the adapter (step 1 above), so this provenance promotes at
**threshold 1** in `promote_candidates` — the pattern `inbox` already uses.
`promote_candidates` itself is unchanged; the only edit is adding `"search": 1`
to the thresholds dict in `discover.py:97`.

Note the two names are different columns in different tables and must not be
conflated: `observations.provenance = 'search'` identifies which adapter
produced the observation, while `discovery_sightings.origin` distinguishes a
Brave result (`'result'`) from an attributed citation (`'citation'`).

### Adapter: `src/cybersauce/discovery/search_results.py`

Registered via `@adapter("search_results")`, plus `KNOWN_ADAPTERS` and
`_DEFAULT_DISCOVERY` in `config.py` (unknown adapter names are a config error
by design).

Per run: tally, filter, resolve, record, emit.

**Filtering** drops three classes — blocked domains, already-resolved domains
(per scratch), and domains already represented in the source list. The last
needs a new helper in `discovery/__init__.py`:

```python
def known_source_domains(sources: list[Source]) -> set[str]:
    """Registrable domains already represented in the source list."""
    return {sourcing.registrable(s.url) for s in sources if s.url} - {""}
```

This uses *all* sources, not just enabled ones: a disabled source is a decision
already made, and re-proposing it is noise.

**Resolution** reuses `inbox._autodiscover`, split so this adapter calls only
the feed-harvesting half. Inbox additionally harvests `rel=me` social profiles,
which is wrong here — we want the publication, not its Twitter account.

**Resolution state** lives in adapter scratch (`state/scratch/search_results.json`),
not SQLite: only `discover` writes it, and `DiscoveryContext.scratch` already
persists per-adapter state. The negative cache is the point — without it, every
dead-end domain that crosses the threshold is re-fetched forever.

### Blocklist

`discovery.search_results.blocked_domains`, matched on registrable domain so
one `mitre.org` entry covers `cwe.`, `attack.`, and `d3fend.`:

```yaml
blocked_domains:
  - first.org        # reference/taxonomy, cited by every CVE item
  - cve.org
  - mitre.org
  - nist.gov
  - github.com       # code and package hosts
  - gitlab.com
  - huggingface.co
  - medium.com       # platforms, archives, CDNs, social
  - web.archive.org
  - archive.ph
  - wikipedia.org
  - youtube.com
  - youtu.be
  - redd.it
  - x.com
```

This is a blocklist of non-publishers — domains where "follow this domain's
feed" is impossible or meaningless — not an allowlist of approved outlets. It
does not reintroduce the domain tiering `sourcing.py` deliberately rejected.

Paywalled domains need no entry: both pools are stripped before enrichment uses
them.

General-news outlets need no entry either. `prompts/curate.md` already directs
the model to reject "aggregator spam, marketing accounts, general-news outlets."
Reuters crossing the threshold is fine — it gets evaluated and rejected on the
merits, which is the system working.

### Prompt

`prompts/curate.md` explains what `inbox` provenance means and needs a matching
line for the new one:

> Provenance "search" means this domain independently covered several stories we
> published — evidence it is active on our beat, but not evidence of quality;
> judge it on the metrics.

Evidence strings are written for the human reading `candidates show` and for
that prompt: `covered 4 of our stories (e.g. "sonicwall-sma1000-zero-day")`.

### Config

```yaml
discovery:
  link_extraction:
    enabled: true
    min_sightings: 1        # was 2 — unreachable at current volume; see below
  search_results:
    enabled: true
    min_stories: 3          # distinct published stories before proposing
    resolve_retry_hours: 24 # backoff after a transient resolution failure
    blocked_domains:        # the non-publisher list given above
      - first.org
      # ...
```

`min_stories: 3` — three distinct published stories over a 90-day window is a
pattern rather than a coincidence, and unlike the old `min_sightings: 2` it is
reachable. The two thresholds are not comparable: 3 here counts distinct
*stories* against a signal that produces several results per run, while 2 there
counted distinct *articles* against a signal that produces two per month.

### Error handling

Adapter crashes are already contained: `discover.py:44` wraps each adapter, so a
failure becomes an error string and the others still run.

Resolution failures need backoff, and this is the sharp edge — `discover` runs
every 6 minutes, so naive retry means ~240 requests/day at one unresponsive
host. Following the precedent in `curate._fetch_failure_verdict`:

| outcome | scratch entry | retried |
|---|---|---|
| feed found | `{"feed": "https://..."}` | never |
| 4xx except 429, or no feed in page | `{"feed": null}` | never — permanent |
| 429, 5xx, timeout, network | `{"feed": null, "retry_after": <iso>}` | after `resolve_retry_hours` |

Writes never endanger the digest: `record_sightings` is called next to
`record_story_links` in `report.py:342`, after the post succeeds. Two accepted
consequences — dry runs persist nothing (correct), and a story enriched but not
published contributes no sightings even though the search was paid for. The
tradeoff buys both ledgers sharing one fingerprint identity.

### Backfill

`cybersauce discover --backfill [N]`, default 200, capped. A one-shot priming
tool, not part of any cron.

`stories.fingerprint` is a normalized label rather than a hash, and the
`headline` column holds that kebab-case label, so the backfill reconstructs the
exact live query — `headline.replace("-", " ")` plus `cve_ids` — not an
approximation.

It **drops `freshness: "pw"` in favour of `pm`**. The live path restricts to the
past week; replaying two-week-old stories under that filter returns nothing
useful. Missing this would produce a silently empty backfill.

Sleeps ~1s between calls for Brave's free-tier rate limit (200 queries ≈ 3½
minutes). Writes to the same table, so `INSERT OR IGNORE` makes re-runs
idempotent. Records search results only — it does not re-fetch pages, so no
citations.

### Testing

Following the existing `httpx.MockTransport` and `conftest` conn-fixture
patterns.

- **store** — `record_sightings` normalizes and dedupes per `(fingerprint, url)`;
  the tally counts distinct fingerprints, not rows (catches a `COUNT(*)`
  regression); prune respects retention.
- **adapter** — threshold−1 emits nothing, threshold emits one Observation;
  blocked domains never resolve; a domain whose registrable form is already a
  source is skipped; a cached `null` prevents a second fetch (assert the
  transport saw one request); 429 sets `retry_after`, 404 does not.
- **enrich** — `Enrichment.sightings` carries both origins, paywalled URLs absent
  from both.
- **report** — recorded fingerprint equals `stories.fingerprint(label, cve_ids)`;
  a dry run writes nothing.
- **config** — new defaults land; an unknown adapter name still raises
  `ConfigError`.
- **backfill** — respects the cap, uses the widened freshness, and a second run
  adds no rows.
- **link_extraction threshold** — a candidate with one vetted link observation
  promotes to `pending`; the six existing `seen` rows promote on the next
  `discover` run.

## Folded in: lowering `link_extraction.min_sightings` to 1

A one-line config change, included here because it shares the goal and the test
surface.

At current volume the threshold of 2 is unreachable — roughly two link
observations per month against a 90-day retention window, so the same URL being
cited twice effectively never happens. It is not filtering a stream; there is no
stream. Its only present effect is stranding all six candidates at `seen`, where
nothing can act on them and the discover -> curate -> approve path has never once
executed end to end.

Lowering it to 1 gives up little that was real. The corroboration property was
already weak: `COUNT(DISTINCT evidence)` counts distinct *articles*, so two
posts from one prolific source already satisfied it. Independent corroboration
was never actually enforced.

What replaces it is the filter that was always doing the work — `curate` fetches
30 days of history, computes novelty/scoop/cadence against the corpus, and asks
the model for a verdict against criteria that already reject aggregator spam,
marketing accounts, and general-news outlets. A weak candidate costs one LLM
call and a rejection.

Cost is bounded on both sides: inflow is ~2 candidates/month at current
extraction rates, and `curation.max_per_run: 10` caps the drain regardless. If
extraction volume ever rises sharply — a source switching to full-text RSS would
do it — the queue lengthens rather than the spend spiking, and the threshold can
go back up.

Immediate effect on the next `discover` run: candidates 1-6 (`@jonasLyk`,
`@fabian_bader`, `@rahulgovind517`, `@hash_kitten`, `cisa.gov` STIX,
`r/CryptoCurrency`) move `seen -> pending` and enter curate. Expect most to be
rejected — two are Twitter handles that cannot be fetched with nitter disabled,
and the STIX XML is not a feed. That is a useful first exercise of the gate
regardless of outcome, and it is the first real test of `curate` against live
candidates.

## Scope

Out of scope, stated so the spec does not overpromise:

- **This does not open the beat.** It widens the loop from "what my sources link
  to" to "who else covers what my sources report." Territory the corpus never
  touches still arrives only through `inbox`.
- **`link_extraction`'s extraction logic is unchanged.** Only its threshold
  moves. It still mines teaser HTML for three shapes, and still finds almost
  nothing — this work routes around that rather than fixing it.
- **No change to nitter, or to the empty-feed hole in `parse_feed_bytes`** that
  makes an anti-bot page parse as a successful empty fetch. Both are real, both
  are separate.
