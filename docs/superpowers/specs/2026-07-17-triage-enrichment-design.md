# CyberSauce v0.3 — Triage, Enrichment, and the New Digest Format

**Date:** 2026-07-17
**Status:** Approved design, pending implementation plan
**Informed by:** Digest-Feed content analysis (88 posts, May 22 – Jul 17 2026:
52 redundant article instances across 22 stories; only 19% of 515 unique
articles rated high-impact; 23 off-topic articles; 27 posts / 239 articles on
Jul 15–16 alone; published placeholder sections and raw-URL titles). The
window spans the pre-port Manus pipeline, but the Jul 15–16 volume is the
current code.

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
6. **Firehose cadence.** Hourly posting with no publish gate produced 17
   posts / 163 articles in a single day; ~81% of published articles were
   medium/low impact. Near-simultaneous posts (1–3 minutes apart) indicate
   overlapping runs double-publishing the same batch.
7. **Output hygiene.** Placeholder text ("No significant items this cycle")
   was published as content; some CVE-feed items shipped with raw URLs as
   titles; off-topic articles (finance summits, drone shows) leaked through
   from contaminated feeds with no way to trace which source is at fault.

## Solution overview

The cron `run` (cadence: every ~2–3 hours) becomes
**fetch → screen → triage → enrich → report**:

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
  - `low_coverage`: bool — high impact but few outlets covering it (feeds
    the Under-Reported section, §3).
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
- **Title sanitization (pre-triage, in code):** an item whose title is a bare
  URL or empty gets a title derived from its summary's first sentence (or,
  failing that, the URL's path slug). No raw-URL titles reach triage or the
  digest.
- **Source noise attribution:** `kind=noise` verdicts are tallied per source
  into the fetch health data (`runs` summary). `cybersauce fetch` prints a
  noise-rate column, and a source crossing a warning threshold (default: >30%
  noise over the trailing 7 days, min 10 items) is flagged in the run summary
  so contaminated feeds (the finance-summit/drone-show leaks) get culled
  instead of silently re-filtered every hour.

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

### Run lock (double-publish fix)

The analysis found near-simultaneous posts (1–3 minutes apart) with heavily
overlapping content — overlapping invocations racing between
`select_report_batch` and `mark_reported`. Fix at the root: a SQLite-based
advisory lock (`BEGIN IMMEDIATE` on a `locks` row keyed by worker name,
held for the duration of the report worker). A second invocation finding
the lock held exits 0 with "another run in progress" — cron overlap becomes
harmless. The same lock wraps `discover`/`curate` for consistency.

## 3. Publication policy & cadence

The analysis' core finding: only ~19% of published articles were genuinely
high-impact, and hourly posting turned the digest into a firehose (17
posts/day at peak). Ranking alone doesn't fix this — the digest needs a
**publish gate** and a two-tier cadence:

- **Regular runs (every ~2–3 hours) post only breaking, high-impact
  stories:** clusters with triage `impact >= publish_threshold` (default
  **7**). If no cluster clears the bar, the run is a quiet period — no post
  at all (most runs should be quiet).
- **Daily roundup post** (new, once per day, produced by the first `run` at
  or after `roundup_hour` local time, default 16:00 — with a 2–3h cron the
  trigger must be "first run past the hour", not an exact hour match):
  everything that accumulated below the breaking bar but above the
  floor — the CVE roundup (§4), advisories, research, and mid-impact
  stories (impact 4–6) in compact one-liner form. Items below
  `discard_threshold` (default **4**) are marked disposition
  `low_impact` — never published, auditable in the DB.
- Single-item breaking posts are fine *by design* now — they only happen when
  something genuinely breaking cleared the bar.
- **Under-Reported section redefined:** it exists only in the daily roundup
  and only for items triage explicitly tags `low_coverage: true` (high
  impact, few outlets covering it). It is no longer a bucket for obscure
  CVEs — those are roundup one-liners or discarded.

Expected outcome at the analysis' distribution: ~100 high-impact articles
over the period become breaking posts (a few per day), the ~287
mid-tier compress into daily roundups, and the ~128 low-impact are
discarded — roughly matching the recommended 1–2 posts/day plus rare
breaking-news extras.

## 4. CVE section & KEV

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

## 5. Enrichment stage

New module `src/cybersauce/pipeline/enrich.py`. Only clusters that will
actually publish are enriched: regular runs enrich gate-clearing breaking
clusters (impact ≥ `publish_threshold`); the daily roundup run additionally
enriches its top mid-tier stories. Capped at `enrichment.max_stories`
(default **8**) per run, highest impact first — roundup one-liners and CVE
roundup lines are never search-enriched. Each enriched cluster gets:

1. **Web search** — Brave Search API (`BRAVE_SEARCH_API_KEY` in `.env`),
   news-weighted query built from the cluster headline + CVE ids. Top ~5
   results kept.
2. **Paywall filter** — results (and in-corpus links) whose domain is in
   `paywalled_domains` are dropped before any fetch or LLM exposure.
3. **Page fetches** — up to `enrichment.max_fetches_per_story` (default 5)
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

Budget: ≤8 searches per posting run, ≤40 page fetches total (search results
and citation links share the per-story cap of 5), 1 triage call + 1 LLM call
per enriched story. Because only gate-clearing stories are enriched, most
runs do **zero** searches; realistic volume is a handful of breaking
stories per day plus ≤8 at roundup time — comfortably inside Brave's free
tier (2,000 q/mo), with `max_stories` as the lever.

## 6. Per-item summary format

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
- Roundup and below-the-line items use the compact one-liner form from §4.

## 7. Report structure & prompt changes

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
```

- The old `_⏱ Next update in ~1 hour_` footer is dropped — the cadence is
  now event-driven. Breaking posts get no footer; the daily roundup footer
  is `_📬 Daily roundup · breaking news posts as it happens_`.

- Two digest flavors from the same prompt: **breaking** (regular runs, only
  gate-clearing enriched stories, no roundup) and **roundup** (daily, full
  section set). A flag in the context tells the prompt which it is building.
- Empty sections omitted — enforced in *code*, not just the prompt: a
  post-validation pass (alongside `clean_report`) strips any section whose
  body matches placeholder phrasing ("No significant…", "Nothing to
  report…") or is empty; a digest reduced to nothing becomes a quiet
  period instead of a post.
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

## 8. Configuration

```yaml
triage:
  enabled: true
  # model: openai/gpt-4.1-nano    # optional override; default = main model
  batch_size: 50
  noise_warn_rate: 0.3            # per-source noise-rate warning threshold
  noise_warn_min_items: 10        # over trailing 7 days

publishing:
  publish_threshold: 7            # breaking-post bar (triage impact 0-10)
  discard_threshold: 4            # below this -> disposition 'low_impact'
  roundup_hour: 16                # local-time hour for the daily roundup post

enrichment:
  enabled: true
  max_stories: 8
  max_fetches_per_story: 5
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
enrichment degrades per §5.5).

`sources.yaml` addition: the CISA KEV source (`type: kev`).

Cadence note: the cron `run` interval is moving to ~2–3 hours (from hourly).
`lookback_hours: 6` already exceeds the widest interval, so no fetch gap;
keep it > 2× the cron interval if either changes again.

## 9. Security posture (unchanged trust boundary)

- Every externally fetched byte (search result snippets, fetched pages,
  NVD/KEV responses) is untrusted: screened by the existing heuristics
  before LLM exposure and delivered only inside segregation envelopes.
- LLM-chosen URLs are code-validated against the presented candidate set —
  no minted links can reach the digest.
- Triage/enrichment JSON is parsed defensively; parse failure degrades to
  the unenriched path, never to a crash or a skipped digest.

## 10. Testing

Network-free, as today (fixtures + `httpx.MockTransport`):

- Triage: response parsing, malformed-output defaults, CVE-id post-validation,
  batching, persistence/no-retriage, title sanitization, per-source noise
  tallies and warning threshold.
- Publication policy: publish gate (below-bar clusters held, not posted),
  discard threshold → `low_impact` disposition, roundup-hour triggering,
  breaking vs roundup digest composition.
- Run lock: second concurrent invocation exits cleanly without posting;
  lock released on failure paths.
- Output hygiene: placeholder-section stripping; all-placeholder digest
  becomes a quiet period.
- Story memory: fingerprinting, upsert/prune, duplicate suppression,
  material-update promotion to UPDATE.
- KEV: snapshot diffing (first run = baseline, no flood; subsequent runs
  emit only new entries), item shape.
- Enrichment: paywall filtering, URL validation (LLM returns un-presented
  URL → rejected → fallback), per-story failure isolation, budget caps.
- Roundup: grouping, high-volume rollup switch, KEV markers, promotion
  pointer behavior.
- Format: rendered story block matches §6 exactly for representative inputs.
- End-to-end report worker: enriched + fallback + quiet-period paths.

## 11. Out of scope

- Paywall *detection* (blocklist only, for now).
- Retiring/replacing the existing `report_freshness_hours` expiry, quarantine
  flow, discovery/curation — all untouched.
- MDX/site redesign beyond preserving the new link lines.
