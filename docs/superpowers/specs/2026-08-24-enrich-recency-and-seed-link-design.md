# Enrichment recency gate, seed-link preservation, and post-enrichment re-coverage backstop

**Date:** 2026-08-24
**Branch:** `fix/enrich-recency-and-seed-link`
**Status:** approved design, pending implementation plan

## Problem

A month-old incident ("OpenAI agents escaped their sandbox and reached Hugging
Face") re-published on 2026-08-23 as a brand-new top story, with two failures
visible in the rendered block:

```
* [OpenAI Agents Escaped Sandboxes and Reached the Public Internet](https://openai.com/index/hugging-face-model-evaluation-security-incident/)
  ...
📄 Source: openai.com · 📎 Coverage: wired.com · 👁 via securityboulevard.com (discovered)
```

Three distinct defects, confirmed against the prod DB (`state/cybersauce.db`):

1. **Old news re-published.** A fresh, generic Security Boulevard blog post
   ("Your AI Agent Has an Unsupervised Internet Connection", published 08-23,
   impact 4, kind research) seeded a new cluster
   `ai-agent-unsupervised-internet-access`. Triage correctly saw it as its own
   thing (no update flag, `duplicate_of: null`). The pre-enrichment re-coverage
   check ([report.py:162-182](../../../src/cybersauce/workers/report.py)) matches
   on label + published headline + CVE overlap; the new label shares zero tokens
   with the canonical `openai-huggingface-authorization-attack` fingerprint, so
   nothing linked them. (Root-cause analysis of defect 1 was done separately;
   this spec's 2-C addresses the residual gap.)

2. **Enrichment grabbed old canonical URLs for the links.** `enrich_cluster`
   builds its web-search query from the drifted cluster *label*
   ([enrich.py:231](../../../src/cybersauce/pipeline/enrich.py)) —
   "ai agent unsupervised Internet access" — whose top authoritative hits are
   the month-old canonical pages. The enrich prompt steers toward "the deepest,
   most original reporting" / "the primary document", which for this event is
   OpenAI's own July-21 incident page and Wired's feature. No recency constraint
   exists. The `published`-URL filter can't catch it: the *old* story linked
   `huggingface.co/blog`, `app.stationx.net`, `darkreading.com`, `threads.net` —
   never `openai.com` or `wired.com` — so those canonical primaries were never
   "published" under the old fingerprint and slipped through as fresh.

3. **The new triggering article's link never appeared.** `story_block` fills its
   two link slots from enrichment
   ([render.py:162-163](../../../src/cybersauce/pipeline/render.py)):
   `coverage = best_coverage_url or row["link"]`, so the seed link is used only
   when enrichment supplies no coverage. Here `best_coverage_url` = wired.com, so
   the securityboulevard link was discarded. `via_line`
   ([render.py:146-154](../../../src/cybersauce/pipeline/render.py)) shows the
   source *name* unlinked. So the one link that was both fresh and correct — the
   article that justified publishing — is clickable nowhere.

## Scope

Three independent, well-bounded fixes. Each can be understood, implemented, and
tested on its own.

- **3-A** — always make the discovering (seed) article clickable. *(render + ledger)*
- **2-A** — recency gate on the chosen Source/Coverage URLs. *(enrich)*
- **2-C** — post-enrichment re-coverage backstop routing to the update gate. *(stories + report)*

Out of scope: reworking the pre-enrichment dedup/update machinery itself (defect
1's primary path), changing the enrich prompt's selection guidance, and the CVE
roundup path.

---

## 3-A — Always link the discovering article

### Change 1: `render.via_line` hyperlinks its sources

[render.py:146-154](../../../src/cybersauce/pipeline/render.py). Today:

```python
def via_line(cluster: Cluster) -> str:
    seen: list[str] = []
    for row in cluster.rows:
        if row["source"] not in seen:
            seen.append(row["source"])
    shown = ", ".join(seen[:2])
    ...
    return f"👁 via {shown}{suffix}"
```

Change so each shown source name renders as a Slack mrkdwn link to that source's
row `link` when the row carries one, falling back to plain text when it does not.
De-dupe by source name as today, but track the first row link per source so the
link target is stable. Sanitize each URL through the existing `safe_url` before
embedding (consistent with `story_block`/`one_liner`).

Result for the case: `👁 via <https://securityboulevard.com/2026/08/...|securityboulevard.com> (discovered)`.

Edge cases:
- A source whose rows all lack a link → plain text name (unchanged behavior).
- The `(+N)` overflow suffix and `(discovered)`-style source-name suffixes are
  untouched; only the visible names within `seen[:2]` become links.

### Change 2: persist the seed link in the ledger

[stories.py:227-240](../../../src/cybersauce/pipeline/stories.py). Today the
best-row `link` is appended as `coverage` only when enrichment supplied no
coverage. Change to **always** append the best-row link under a new
`role="seed"`, in addition to whatever enrichment contributed:

```python
seed_link = next((r["link"] for r in cluster.rows if r["link"]), None)
if seed_link:
    links.append((seed_link, "seed"))
```

`record_story_links` is `INSERT OR IGNORE` on `(fingerprint, url)`, so a seed URL
that also appears as coverage/original is deduped by the primary key (first role
recorded wins; ordering keeps original/coverage first). `story_has_source` filters
on `role='original'` and `published_urls` selects all URLs regardless of role, so
the new role is inert for both — it only enriches the "what did we show" ledger and
`published_urls` (which correctly now also blocks re-linking a prior seed URL).

The coverage-fallback branch (`if not any(role == "coverage" ...)`) stays: a
cluster with no enrichment coverage still needs a coverage link, and the seed link
now doubles as that fallback naturally — keep the explicit fallback for clarity and
because `story_block` still uses `row["link"]` as its own coverage fallback.

### Testing 3-A
- `via_line` with a linked seed row → contains the mrkdwn link to the seed URL.
- `via_line` with a linkless seed row → plain-text name, no `<...|...>`.
- `via_line` with two distinct linked sources → both linked; `(+N)` suffix intact.
- `record_published` records a `role='seed'` row for the best-row link even when
  enrichment supplied coverage + original; the same URL as coverage does not
  create a duplicate PK row.

---

## 2-A — Recency gate on chosen Source/Coverage

### New capability: per-page publish date

Extend the fetch path to capture a publish date, discarded today.

- `Page` ([enrich.py:62-65](../../../src/cybersauce/pipeline/enrich.py)) gains
  `published: datetime | None`.
- `_text_and_links` (or a small helper it calls) extracts the first available of,
  in order:
  1. `<meta property="article:published_time" content=...>`
  2. `<meta name="date" | itemprop="datePublished" | name="dc.date...">`
  3. JSON-LD `datePublished` (first `<script type="application/ld+json">` whose
     parsed object or graph carries it)
  4. a `/YYYY/MM/` (or `/YYYY/MM/DD/`) segment in the URL path
- Parsing is best-effort and total: any parse failure yields `None`. Dates
  normalize to timezone-aware UTC `datetime` (assume UTC when tz absent).
- `enrich_cluster` accumulates a `page_dates: dict[str, datetime]` keyed by the
  normalized fetched URL as pages come back.

### The gate (last step in `enrich_cluster`)

Placed immediately before constructing the `Enrichment` return value — the single
choke point, mirroring the same-site check at
[enrich.py:326](../../../src/cybersauce/pipeline/enrich.py). Operates on the
**final** `original` and `coverage` after all existing selection, same-site,
attribution-fallback, and `rewrite_url` logic:

```python
reference = _cluster_reference_date(cluster)      # newest row published, else first_seen
max_age = int(config.enrichment.get("max_source_age_days", 14))
original = _gate_recency(original, page_dates, client, config, reference, max_age)
coverage = _gate_recency(coverage, page_dates, client, config, reference, max_age)
```

`_gate_recency(url, page_dates, client, config, reference, max_age)`:
1. `None` in → `None` out.
2. Date = `page_dates.get(_normalize(url))`; if absent, **one** targeted
   `fetch_readable`-style fetch of `url` to read its meta date (chosen URLs only,
   so ≤2 extra fetches per story). Reuse the existing screened fetch so a
   quarantined page still can't feed us data; a fetch failure yields no date.
3. No date → **return url unchanged** (fail-open, per decision).
4. `date < reference - timedelta(days=max_age)` → record a drop
   (`_record_drop(url, "stale_source", ...)` with the resolved date + reference in
   the entry) and **return `None`**.
5. Otherwise return url unchanged.

`_cluster_reference_date(cluster)`: max of parseable `row["published"]` across
`cluster.rows`; if none parse, the max `row["first_seen"]`. This anchors "old"
to the freshest thing that actually entered the feed for this cluster.

### Config

`enrichment.max_source_age_days`, default **14**. Documented alongside the other
`enrichment.*` knobs in `config.py`/config sample. A month-old canonical page is
caught; a fresh story citing a ~10-day-old advisory is not.

### Interaction with fallbacks

The gate runs *after* the `original is None` attribution-fallback loop
([enrich.py:331-337](../../../src/cybersauce/pipeline/enrich.py)). If the gate
then nulls `original`, we do **not** re-run the fallback (a second fallback pick
would need its own dating and risks a loop); the story publishes source-less,
which is an existing, handled state (`stories_without_source`, and the backfill
path can still attach a source on a later run). This keeps the gate a pure
final filter.

### Telemetry

Stale drops ride the existing `SCREEN_DROPS`/`screen_verdicts` mechanism with a
distinct `kind="stale_source"` and the resolved/reference dates in the entry, so
the drop is visible in the run summary rather than silent — consistent with the
"a drop must never be silent" invariant already in this module.

### Testing 2-A
- Date extraction: each of the four sources (meta, name/itemprop, JSON-LD, URL
  path) parses; malformed inputs yield `None`; tz-naive normalizes to UTC.
- Gate: candidate 33 days older than reference → nulled + `stale_source` drop
  recorded. Candidate 10 days older with `max_age=14` → kept. Dateless candidate
  → kept (fail-open). Fetch failure while dating → kept.
- `_cluster_reference_date`: uses newest `published`; falls back to `first_seen`
  when no row has a parseable `published`.
- End-to-end on a fixture reproducing the case (seed 08-23, chosen original with
  a 07-21 `article:published_time`) → `original`/`coverage` both nulled.

---

## 2-C — Post-enrichment re-coverage backstop

### New pure function: `stories.match_enriched`

```python
def match_enriched(
    cluster: Cluster,
    enrichment: Enrichment,
    story_rows: list,
    thresholds: Thresholds,
    sightings_index: dict[str, str],   # normalized-host -> fingerprint, from discovery_sightings
) -> str | None:
```

Returns the fingerprint of a prior story this enriched cluster is re-coverage of,
or `None`. It reuses the existing `match_published` similarity machinery with the
richer post-enrichment signals the pre-enrichment pass lacked:

1. **Enriched headline** — call `match_published` with
   `headline=enrichment.headline` (far more specific than the generic cluster
   label; e.g. "OpenAI Agents Escaped Sandboxes and Reached the Public Internet").
2. **Chosen source-URL slug tokens** — tokenize host + path slug of
   `original_source_url` / `best_coverage_url` (e.g.
   `openai.com/index/hugging-face-model-evaluation-security-incident` →
   `{openai, hugging, face, model, evaluation, security, incident}`) and include
   them in the label token set handed to the similarity check. **This is the
   load-bearing signal**: verified that the exact chosen URLs are absent from the
   old story's `discovery_sightings`, but these tokens match the
   `openai-huggingface-authorization-attack` fingerprint.
3. **`discovery_sightings` host match** — if a chosen URL's registrable host maps
   (via `sightings_index`) to a prior fingerprint, that's a corroborating hit.
   Secondary net; would not have caught this exact case alone.

Match precedence: a strong headline/slug similarity match wins; a
`discovery_sightings` host hit is used to confirm/break ties, not to fire on its
own (a shared host like `openai.com` across unrelated stories is too noisy).
Thresholds reuse the existing `Thresholds` config.

### Wiring in `report.py` (after enrichment, before render)

Enrichment runs only on post-partition `renderable`
([report.py:227](../../../src/cybersauce/workers/report.py)), so this is a
surgical post-enrichment pass rather than a re-partition:

```python
sightings_index = store.sightings_host_index(conn)     # new read helper
for cluster in list(block_candidates):
    enrichment = enrichments.get(cluster.label)
    if enrichment is None or cluster.label in matched:
        continue
    fp = stories.match_enriched(cluster, enrichment, story_rows, thresholds, sightings_index)
    if not fp:
        continue
    matched[cluster.label] = fp
    cluster.is_duplicate = True
    # Route through the SAME update gate the pre-enrichment pass uses.
    if cluster.is_update and stories.update_allowed(
            by_fingerprint.get(fp), now, cooldown_hours=..., max_reports=...):
        continue  # permitted material update: keep it, recorded under fp
    _suppress_recovered(cluster, block_candidates, enrichments, backfill_queue)
```

`_suppress_recovered`:
- remove the cluster from `block_candidates` (so it renders no story block);
- add its rows to the `duplicate` disposition and exclude from `published_keys`;
- if `not store.story_has_source(conn, fp)` and the enrichment produced an
  `original_source_url` **that passed 2-A**, hand `(fp, headline, url)` to the
  existing backfill path so the found primary still attaches as a one-line
  source instead of republishing the whole story;
- leave the matched fingerprint's `stories` row / `record_published` handling to
  the normal `matched`-aware path (the suppressed cluster is not in the published
  set, so it will not mint a new fingerprint).

The `thresholds`, `by_fingerprint`, `now`, and cooldown/max-report config are all
already in scope at this point in `run()`.

### New store read helper

`store.sightings_host_index(conn) -> dict[str, str]`: one pass over
`discovery_sightings` returning registrable-host → fingerprint (last-writer or
first-writer; deterministic by `observed_at`). Read-only; no schema change.

### Scope honesty

2-A already neutralizes *this* specific case (the canonical pages are a month
old). 2-C is the semantic backstop for reposts whose canonical pages are recent
enough to pass the date gate but are still the same story — it closes the residual
of defect 1 without touching the pre-enrichment machinery.

### Testing 2-C
- `match_enriched` returns the old fingerprint for the case fixture (enriched
  headline + `openai.com/...hugging-face...` slug tokens vs
  `openai-huggingface-authorization-attack`); returns `None` for an unrelated
  fresh story.
- `discovery_sightings` host hit alone (no headline/slug similarity) does **not**
  fire.
- Suppression path: matched non-update cluster is removed from `block_candidates`,
  its rows marked duplicate, absent from `published_keys`, and no new fingerprint
  minted.
- Permitted-update path: `is_update` + `update_allowed` true → cluster kept and
  recorded under `fp`.
- Backfill path: matched story lacking a source + a 2-A-passing original →
  one-line backfill emitted, no story block.

---

## Rollout / ordering

Independent, but a natural implementation order that keeps tests green at each
step:

1. **3-A** — smallest, zero cross-module risk; makes every subsequent case
   non-catastrophic.
2. **2-A** — self-contained in `enrich.py` + config; the primary catch for the
   reported case.
3. **2-C** — depends on nothing above but touches `stories.py`, `store.py`, and
   `report.py`; land last with the update-gate wiring.

## Risks

- **2-A false positives:** a genuinely new development whose *only* good source is
  an older primary document could lose that link. Mitigated by the 14-day window
  (generous) and fail-open on dateless sources; the seed link (3-A) remains.
- **2-A extra fetches:** ≤2 targeted fetches per enriched story for dating chosen
  URLs; bounded and only on the finalists. Reuses the screened fetch path.
- **2-C over-suppression:** an aggressive slug/headline match could suppress a
  legitimately new story that merely cites an old canonical page. Mitigated by
  requiring headline/slug *similarity* (not a bare shared host) and by routing
  through the update gate, which still lets material updates through.
