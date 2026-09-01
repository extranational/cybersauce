# Source telemetry baseline

Date: 2026-08-31
Status: design approved

## Problem

`workers/report.py` has emitted `stories_with_source` / `stories_without_source`
into every run summary since the source-first work shipped. Across 576 report
runs it has read 415 with / 317 without the whole time. Six spec violations
shipped underneath that number for a month without anyone noticing.

The field is not wrong. It is *uninterpretable*, for two independent reasons.

**No expected value.** 415/317 is a fact with nothing to be measured against.
A reader cannot tell whether it is the designed behaviour or a 97% failure. A
metric with no baseline is decoration.

**Blended populations.** Measured over the story ledger, the with-source rate
splits:

| bucket | with source | without | rate |
|---|---|---|---|
| CVE | 79 | 808 | 8.9% |
| non-CVE | 409 | 219 | 65.1% |

The two populations differ by 7x, and CVE volume dominates the mix. The blended
figure is a weighted average that cannot move far enough to alarm even when one
population collapses. Splitting by this axis is not a refinement; without it any
expected value repeats the original mistake at higher resolution.

## What the live code actually produces

Measured 2026-08-31 by running the real `enrich._text_and_links` and
`sourcing.source_candidates` over every stored item carrying `raw_html`:

| stage | count | kill |
|---|---|---|
| items with `raw_html` | 12,001 | — |
| yield >=1 anchor | 2,649 | 78% |
| >=1 off-host anchor | 1,273 | 52% |
| >=1 attributed candidate | **39** | **97%** |
| >=1 corroborated | 35 | |
| >=1 domain match | 28 | |

The 2026-08-03 spec justified itself with "40 candidates survive all three
gates" over 911 items carrying `raw_html`, 176 of which contained anchors. The
corpus is now 13x larger and the survivor count is **39**. Attribution (SF R3)
is where the funnel dies and it does not scale with the corpus at all.

Two caveats this baseline records rather than resolves, because fixing them
belongs to other sessions:

- **This funnel is not the path production runs.** `source_candidates` is
  called in exactly one place (`enrich.py:456`) and only on *fetched* pages;
  stored `raw_html` never reaches it. This measurement reproduces what the
  2026-08-03 spec measured, over the same input class, with today's code. That
  the two disagree is itself the finding, and is already logged as drift in
  `tests/test_spec_invariants.py::test_inv_feed_raw_html_is_mined_for_attributed_sources`.
- **The CVE bucket is inflated.** `record_published` records roundup clusters
  alongside enriched stories, so the CVE bucket contains stories that never
  reach enrichment and therefore could never carry a source. 8.9% is a floor on
  the true enriched-CVE rate, not an estimate of it.

## Non-goals

No extraction or enrichment behaviour changes. Other sessions own those fixes,
and this work exists so their before/after is trustworthy. Everything here is
additive: a read-only script, a new test, and new summary fields.

## Design

Three layers, each with exactly one job and one failure mode.

### 1. `scripts/source_funnel.py` — the measurement

Read-only against the live DB (`--db`, default `state/cybersauce.db`), opened
through a `mode=ro` URI as `scripts/extract_replay_sample.py` does. Reports:

- the funnel table above, stage by stage with kill rates
- the published with/without split by CVE vs non-CVE, from
  `stories JOIN story_links`, with the roundup caveat stated inline
- the run-summary aggregate across `runs`, and where the three disagree

It calls the real `enrich._text_and_links` and `sourcing.source_candidates`.
No reimplementation of the gates: a script that measured its own copy of the
logic would report on code that does not ship.

`--freeze` writes the fixture for layer 2.

### 2. `tests/test_source_baseline.py` — the code guard

A floor test over a frozen corpus slice. Guards the extraction *code*:
deterministic, runs on any clone, fails when a change makes the funnel worse.

**Fixture:** `tests/fixtures/source_funnel_corpus.jsonl` — all 2,649 stored
items whose `raw_html` contains an anchor, carrying `key`, `link`, `source`,
`cve_ids`, and `raw_html` capped at 20,000 chars (matching the existing
sampler's cap). Items with no anchor cannot produce a candidate and are
excluded; every stage below "has anchor" is therefore measurable from the
fixture alone.

Uniform random sampling was rejected: survivors are 39 in 12,001 (0.3%), so a
1,500-item slice would hold about five and the floor would be noise.

**Assertions are floors (`>=`), not equalities.** Other sessions are actively
fixing extraction, and their fixes must raise these numbers without turning
the suite red. A regression lowers them and fails.

**Ratchet convention:** when a fix raises a stage, re-run the script and raise
that floor in the same commit. The commit diff is then the record of the
pipeline moving, which is the artifact this work exists to produce.

### 3. Run summary — the production guard

The frozen fixture cannot see production drift, so the summary carries the
same measurement against live output. `_run_locked` gains, replacing nothing:

```
stories_with_source_cve       stories_without_source_cve
stories_with_source_noncve    stories_without_source_noncve
cve_source_rate               noncve_source_rate
source_rate_floor_cve         source_rate_floor_noncve
source_floor_breach           # true when either rate is under its floor
```

`stories_with_source` / `stories_without_source` are kept unchanged so the 576
runs of history stay comparable.

The split key is `bool(cluster.cve_ids)` over `block_candidates`, which is in
scope at summary time and is the same list enrichment ran over. `enrichments`
is keyed by `cluster.label`, so the join is a label lookup.

Floors live in `config.yaml` under `enrichment`, precedent
`triage.noise_warn_rate`:

```yaml
source_rate_floor_cve: 0.03
source_rate_floor_noncve: 0.45
```

These are deliberately set below the ledger's 8.9% / 65.1% rather than at them,
because the summary's population is not the ledger's. The summary measures the
clusters enrichment actually ran over in one run; the ledger measures every
recorded story ever, roundup entries included. No per-run split exists in the
576 runs of history, so the true enriched rates cannot be recovered
retroactively. The floors therefore start as collapse detectors, not as
targets, and get ratcheted up once live runs have reported the real enriched
split. A bucket with no stories in a run is not a breach.

### Error handling

The script exits non-zero with a clear message when the DB is missing or
unreadable, and never writes to it. The summary computation is arithmetic over
data already in memory: it cannot raise, and it cannot alter what publishes.

## Testing

- Funnel floors over the frozen fixture, one per stage.
- Every stage count is monotonically non-increasing down the funnel.
- Summary emits all bucket fields, and the CVE/non-CVE counts sum to the
  existing blended counts.
- `source_floor_breach` is true when a rate is under its floor, false when
  above, and false when the bucket is empty.
- Legacy `stories_with_source` / `stories_without_source` keep their meaning.
