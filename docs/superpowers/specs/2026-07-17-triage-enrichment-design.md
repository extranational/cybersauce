# CyberSauce v0.3 — Triage, Enrichment, and the New Digest Format

**Date:** 2026-07-17
**Status:** Approved design, pending implementation plan

## Problem

The hourly digest is produced by a single LLM call over a JSON dump of all
vetted-unreported items, truncated at 28,000 characters. Consequences:

1. **CVE noise.** Dozens of CVEs arrive daily and either flood the digest or
   get dropped arbitrarily by the char cap. No grouping by vendor/severity,
   no guaranteed coverage of CISA KEV additions.
2. **Weak dedup.** Identity is exact URL/title-hash only
   (`pipeline/dedupe.py`). The same story from five outlets appears five
   times; a story reported Monday reappears Wednesday when a slow outlet
   covers it.
3. **Impact selection is fragile.** One prompt does selection, summarization,
   and formatting simultaneously; truncation drops items blindly.
4. **No source chain.** Items link to whatever feed we fetched, not the best
   coverage, and never to the primary source (vendor advisory, research
   report) the article cites.
5. **Paywalled links** (NYT, WSJ, …) get surfaced.

## Solution overview

The hourly `run` becomes **fetch → screen → triage → enrich → report**:

```
fetch (unchanged)                 screen (unchanged)
      │                                 │
      ▼                                 ▼
 raw items ───────────────────► vetted items
                                        │
                              TRIAGE (1 cheap LLM call)
                              impact / cve_ids / cluster / kind
                              cross-run story dedup
                                        │
                     ┌──────────────────┼─────────────────────┐
                     ▼                  ▼                     ▼
             top ~8 clusters      CVE roundup            duplicates
             ENRICH (search +     (grouped one-liners)   (suppressed or
             citations + best                             UPDATE items)
             coverage + summary)
                     └──────────────────┴───────────┐
                                                    ▼
                                    REPORT (assembly LLM call)
                                    → Slack + MDX (unchanged delivery)
```

Enrichment failures never block the digest: a story whose search or fetch
fails falls back to its best in-corpus link and an unenriched summary.

## 1. Triage stage

New module `src/cybersauce/pipeline/triage.py`, invoked from the report
worker before synthesis (and skippable via config kill switch).

- **Input:** all vetted-unreported items — titles + summaries trimmed to
  ~300 chars each — plus the recent story index (see §2). Batches of ~50
  items per call if the batch is large; content wrapped with the existing
  segregation envelope (`build_envelope`, untrusted).
- **Output per item (JSON):**
  - `impact`: 0–10 against the priority rubric (active exploitation > KEV >
    CVSS 8+/PoC > major breach > new TTPs > actionable advisory > research >
    the rest). The relevance filter currently in `prompts/report.md` §2
    moves here: irrelevant items score 0.
  - `cve_ids`: list extracted from title/summary (post-validated against
    `CVE-\d{4}-\d{4,}` — the LLM extracts, code verifies).
  - `cluster`: short story label; same-story items share a label.
  - `kind`: `exploit-activity | cve | breach | research | advisory | noise`.
  - `duplicate_of`: story fingerprint from the index if this is re-coverage
    of an already-reported story; plus `material_update: bool` with a one-line
    reason when the re-coverage adds something (new CVE, exploitation began,
    scope grew).
- **Persistence:** results stored on the item row (new columns `impact`,
  `cve_ids`, `cluster`, `kind`, `triage_json`) so a failed downstream stage
  never re-pays for triage. Items already triaged are not re-sent.
- **Model:** `triage.model` config key, default the main `model`
  (gpt-4.1-mini). Prompt lives in `prompts/triage.md`.
- **Malformed output policy:** items the LLM skips or mangles default to
  `impact=5, kind=research, cluster=<title>` — never silently dropped.

## 2. Dedup & story memory

New table:

```sql
CREATE TABLE stories (
  fingerprint TEXT PRIMARY KEY,   -- normalized cluster label + sorted CVE ids
  headline    TEXT NOT NULL,
  cve_ids     TEXT,               -- JSON list
  first_reported TEXT NOT NULL,   -- ISO timestamp
  last_updated   TEXT NOT NULL,
  report_count   INTEGER DEFAULT 1
);
```

- After each successful post, every reported cluster is upserted.
- Rows older than `stories_retention_days` (default 7) are pruned.
- Triage receives the current index (fingerprint + headline + CVE ids) as
  trusted context and assigns `duplicate_of` matches.
- Duplicates without a material update get item disposition
  `duplicate` (new disposition value, alongside `pending|reported|expired`) —
  suppressed from digests but auditable.
- Duplicates **with** a material update surface as `↑ UPDATE` items and bump
  `last_updated` / `report_count`.

Within-run dedup falls out of clustering: one digest entry per cluster,
regardless of how many outlets are in it.

## 3. CVE section & KEV

### KEV fetcher

- New fetcher type `kev` (in `src/cybersauce/fetchers/`), pointed at
  `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`,
  added to `sources.yaml`.
- Keeps a snapshot cursor in `state/scratch/kev.json` (last seen
  `catalogVersion` + CVE id set); each run emits only **new** entries as
  items — one per CVE, title
  `KEV: CVE-YYYY-NNNN — <vendor> <product> — <vulnerabilityName>`, summary
  containing required action + due date. These flow through the normal
  screen → triage path; triage tags them `kind=cve` with a KEV marker (KEV
  membership is also recorded structurally, not just in prose).

### CVE roundup

- All triaged items with `kind=cve` that are **not** promoted into a top
  cluster collect into the roundup, grouped by vendor:
  - Normal volume: one line per CVE —
    `` `CVE-2026-XXXX` — Vendor Product — CVSS 9.8 — patch available — [KEV] ``
  - High volume (> ~15 CVEs): per-vendor rollup lines —
    `Ivanti: 6 CVEs (worst 9.1, 2 in KEV) — <link to advisory>`
- The roundup is assembled **in code** (deterministic formatting), passed to
  the report call as a pre-formatted block.
- A CVE with exploit activity (`kind=exploit-activity` or KEV) and high
  impact is promoted to the top sections; it then gets a one-line pointer in
  the roundup rather than a duplicate entry.

### NVD enrichment (optional)

- When an item's text lacks a CVSS score, look it up via the NVD 2.0 API.
- New table `cve_cache (cve_id PRIMARY KEY, cvss REAL, vendor TEXT,
  product TEXT, fetched_at TEXT)`; NVD is rate-limited (5 req/30s keyless),
  so lookups are capped per run (`enrichment.nvd_max_per_run`, default 10)
  and failures are silently skipped. Kill switch `enrichment.nvd_enabled`.

## 4. Enrichment stage

New module `src/cybersauce/pipeline/enrich.py`. Top `enrichment.max_stories`
(default **8**) clusters by impact, minus suppressed duplicates, each get:

1. **Web search** — Brave Search API (`BRAVE_SEARCH_API_KEY` in `.env`),
   news-weighted query built from the cluster headline + CVE ids. Top ~5
   results kept.
2. **Paywall filter** — results (and in-corpus links) whose domain is in
   `paywalled_domains` are dropped before any fetch or LLM exposure.
3. **Page fetches** — up to `enrichment.max_fetches_per_story` (default 3)
   of: top search results and any outbound "original source" links found in
   our own fetched copies of the story (vendor advisory, research report,
   CERT bulletin — detected by the enrichment LLM call from the article
   text, then fetched). Fetched pages are stripped to readable text and
   **pass through the security screen's heuristics** before LLM exposure;
   they are transient (not stored as items).
4. **One LLM call per story** (segregated envelope; `enrichment.model`
   config, default main model) returning JSON:
   - `best_coverage_url` — chosen for depth/originality/clarity; must be one
     of the presented candidate URLs (code-validated — the LLM cannot mint
     URLs, mirroring the existing `mdx.validate` philosophy).
   - `original_source_url` — the primary source, when one exists
     (same must-be-presented validation).
   - `summary` — 2–3 sentences: what happened / why it matters / action.
   - `headline` — tight rewrite.
5. **Fallbacks** — no search key, search failure, all-paywalled results, or
   fetch failures degrade per-story to: best in-corpus link as coverage, no
   original-source line, summary written by the report call from item text.
   Enrichment never raises out of the stage.

Budget per run at defaults: 8 searches, ≤24 page fetches total (search
results and citation links share the per-story cap of 3), ~9 LLM calls
(1 triage + 8 story). Brave free tier
(2,000 q/mo) covers ~8/hour only at partial utilization; quiet hours
(no items → no searches) keep it in range, and `max_stories` is the lever.

## 5. Per-item summary format

Enriched stories render identically every time (assembled by the report
call from enrichment JSON; format is specified in the prompt with a literal
example):

```
🔥 9.2 | *Ivanti EPMM zero-days chained in the wild* `CVE-2026-4427` `CVE-2026-4428`
Two-sentence summary of what happened and why it matters. One sentence of
action if applicable.
📎 <best-coverage-url|Coverage: BleepingComputer> · 📄 <original-url|Original: Ivanti advisory> · 👁 via @vxunderground, r/blueteamsec (+3)
```

- **Line 1:** impact emoji tier (🔥 ≥9, 🚨 ≥7, ⚠️ ≥5, 📌 below) + numeric
  score, bold headline, CVE ids in code spans. UPDATE items prefix
  `↑ UPDATE |`.
- **Lines 2–3:** what happened / why it matters / what to do.
- **Line 4:** `📎 Coverage` = enrichment's best link; `📄 Original` = primary
  source (omitted when none); `👁 via` = the CyberSauce feed(s) that surfaced
  the story, `+N` for additional clustered outlets.
- Roundup and below-the-line items use the compact one-liner form from §3.

## 6. Report structure & prompt changes

`prompts/report.md` is rewritten as an **assembly** prompt: it receives
pre-written story blocks (trusted-ish — they're our own LLM's output, still
delivered in the user message), the pre-formatted CVE roundup, and any
unenriched leftovers, and composes:

```
🔐 *CyberSauce Intel — {timestamp}*
🚨 ACTIVE EXPLOITATION
💥 BREACHES & INCIDENTS
🔓 CVEs & KEV            ← roundup section
🕵️ RESEARCH & DEEP DIVES
📋 ADVISORIES
📰 UNDER-REPORTED
_⏱ Next update in ~1 hour_
```

- Empty sections omitted, as today.
- Selection judgments no longer live in this prompt (triage owns them); the
  report call must not drop or rewrite enriched story blocks except for
  length.
- Length: the digest may exceed one Slack message; `slack.chunk()` already
  splits on section headers. Target ≤2 messages typical; the roundup is the
  natural second chunk. `ITEMS_JSON_MAX_CHARS` truncation is replaced by
  impact-ranked selection — overflow drops the *lowest* impact leftovers.
- MDX generation (`prompts/mdx.md`) is fed the same report text as today;
  the only change is a note that Coverage/Original/via links must be
  preserved.

## 7. Configuration

```yaml
triage:
  enabled: true
  # model: openai/gpt-4.1-nano    # optional override; default = main model
  batch_size: 50

enrichment:
  enabled: true
  max_stories: 8
  max_fetches_per_story: 3
  # model: openai/gpt-4.1         # optional override
  nvd_enabled: true
  nvd_max_per_run: 10

stories_retention_days: 7

paywalled_domains:
  - nytimes.com
  - wsj.com
  - ft.com
  - bloomberg.com
  - theinformation.com
  - washingtonpost.com
  - economist.com
```

`.env` additions: `BRAVE_SEARCH_API_KEY` (optional — absent disables search,
enrichment degrades per §4.5).

`sources.yaml` addition: the CISA KEV source (`type: kev`).

## 8. Security posture (unchanged trust boundary)

- Every externally fetched byte (search result snippets, fetched pages,
  NVD/KEV responses) is untrusted: screened by the existing heuristics
  before LLM exposure and delivered only inside segregation envelopes.
- LLM-chosen URLs are code-validated against the presented candidate set —
  no minted links can reach the digest.
- Triage/enrichment JSON is parsed defensively; parse failure degrades to
  the unenriched path, never to a crash or a skipped digest.

## 9. Testing

Network-free, as today (fixtures + `httpx.MockTransport`):

- Triage: response parsing, malformed-output defaults, CVE-id post-validation,
  batching, persistence/no-retriage.
- Story memory: fingerprinting, upsert/prune, duplicate suppression,
  material-update promotion to UPDATE.
- KEV: snapshot diffing (first run = baseline, no flood; subsequent runs
  emit only new entries), item shape.
- Enrichment: paywall filtering, URL validation (LLM returns un-presented
  URL → rejected → fallback), per-story failure isolation, budget caps.
- Roundup: grouping, high-volume rollup switch, KEV markers, promotion
  pointer behavior.
- Format: rendered story block matches §5 exactly for representative inputs.
- End-to-end report worker: enriched + fallback + quiet-period paths.

## 10. Out of scope

- Paywall *detection* (blocklist only, for now).
- Retiring/replacing the existing `report_freshness_hours` expiry, quarantine
  flow, discovery/curation — all untouched.
- MDX/site redesign beyond preserving the new link lines.
