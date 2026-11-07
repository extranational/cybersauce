# CyberSauce — Data Flow: `run` → Slack

*How one `cybersauce run` turns fetched feeds into a posted digest.*

This traces the hourly pipeline as a sequence of numbered operations. Each step
lists its **operation**, **inputs**, **logic**, and **outputs**. Code pointers are
given as `module → function` so you can jump to the source.

> **The two output shapes.** Every posted item is rendered as one of two things:
> a **story block** (multi-line: headline, summary bullets, Source/Coverage/via links)
> or a **one-liner** (`• *label* (impact) — <link|source>`). Which one you get is
> decided at **Step 9 (policy)**, not at render time. A digest that is "all one item
> per line with a single link" is a digest where almost everything landed in the
> one-liner bucket. See the [note at the end](#why-todays-digest-looks-different).

---

## Legend

| Term | Meaning |
|------|---------|
| **row** | one vetted feed item (a DB record in `items`) |
| **cluster** | one *story* — a group of rows triage judged to be about the same event |
| **impact** | triage's 0–10 severity score for a cluster |
| **enrichment** | the web-searched, LLM-summarized version of a cluster |
| **breaking / mid-tier** | impact ≥ `publish_threshold` (7) vs. between discard (4) and publish (7) |

**Exit codes** (returned to the Hermes cron): `0` ok/quiet · `1` config · `2` LLM · `3` Slack · `4` MDX (Slack already posted).

---

## Phase A — Ingest

### 1. Entry & config load
- **Operation:** `cli.py → main` parses `run [--dry-run]`, then `cmd_run`.
- **Inputs:** CLI args; `.env` (secrets); `config.yaml`; `sources.yaml`; `cybersauce.db`.
- **Logic:** Load config/sources, open the SQLite connection. A `ConfigError` here exits `1` before any work.
- **Outputs:** `config`, `sources`, live DB `conn` → handed to the fetch worker.

### 2. Fetch all sources
- **Operation:** `workers/fetch.py → run` (async fan-out via `fetchers.fetch_all`).
- **Inputs:** enabled `sources` (RSS, KEV, Reddit, Mastodon, etc.), `lookback_hours` window.
- **Logic:** Concurrently pull each source; collect items and per-source errors. No LLM, no dedup yet.
- **Outputs:** raw `Item` list + error list; per-source counts.

### 3. Persist raw & de-dup on insert
- **Operation:** `store.insert_raw_items`.
- **Inputs:** fetched items.
- **Logic:** Insert new rows keyed by a content key; already-seen keys are skipped (overlap dropped here).
- **Outputs:** `new_keys` — only the genuinely new rows continue.

### 4. Security screen (raw → vetted | quarantined)
- **Operation:** `screen.screen_items` (heuristics + optional SafePrompt).
- **Inputs:** `new_keys`; `screen.*` config; `SAFEPROMPT_API_KEY` (if present).
- **Logic:** Score each row for prompt-injection / smuggling signals. Score ≥ `quarantine_score` (3.0, needs ≥2 signal classes) → **quarantined** (held out of the digest, reviewable via `quarantine list`). Otherwise → **vetted**. Fail-open if the API is down.
- **Outputs:** `vetted_keys`; quarantined rows parked. Old items pruned (`items_retention_days`). *`fetch` run recorded.*

> The `run` command chains straight from here into the report worker; its exit code becomes the run's exit code.

---

## Phase B — Select the batch & score it

### 5. Acquire the report lock
- **Operation:** `workers/report.py → run` → `runlock.acquire(conn, "report")`.
- **Logic:** If another report is mid-flight, exit `0` immediately (no double-post). Lock released in a `finally`.
- **Outputs:** exclusive right to build this digest.

### 6. Load the reportable batch
- **Operation:** `report.py → _load_rows` → `store.select_report_rows`.
- **Inputs:** DB state (**not** "what this run fetched"); `report_freshness_hours` (48h).
- **Logic:** Select vetted-but-unreported rows inside the freshness window. Rows older than that are **expired** (stay auditable, never posted). Titles are sanitized once and persisted here.
- **Outputs:** mutable `rows` + expired count. **If empty → "quiet period", record run, exit `0`.**

### 7. Triage (the one cheap LLM pass)
- **Operation:** `report.py → _triage_rows` → `pipeline/triage.py → run_triage`.
- **Inputs:** untriaged rows only; the published-story index (`story_index_max` most recent).
- **Logic:** One batched LLM call scores each row: **impact 0–10**, **kind** (cve / exploit / breach / research / advisory), **CVE ids**, a **cluster label**, vendor, and re-coverage/update hints. Results are persisted so a row is never re-scored. Previously-triaged rows are rehydrated from their columns (no LLM cost).
- **Outputs:** `results` = `{row key → TriageResult}`.

### 8. Build clusters
- **Operation:** `triage.py → build_clusters`.
- **Inputs:** `rows` + `results`.
- **Logic:** Group rows by cluster label into `Cluster` objects; a cluster takes the max impact/kind of its rows, the union of CVE ids, first-seen vendor. Sorted by descending impact.
- **Outputs:** `clusters` — the unit everything downstream operates on.

### 8a. Re-coverage check (deterministic)
- **Operation:** `report.py → _mark_recoverage` → `stories.match_published`.
- **Inputs:** clusters; published-story memory (`stories_retention_days` = 45d); triage similarity thresholds.
- **Logic:** Match each cluster against already-published stories (label/headline overlap, or CVE-id Jaccard when both sides carry ids). A match sets `is_duplicate`; an out-of-budget "update" is downgraded so it can't bypass suppression.
- **Outputs:** `matched` = `{label → fingerprint}` of stories being re-covered.

---

## Phase C — Publication policy (the block-vs-line decision)

### 9. Partition by impact + vendor cap ⭐
- **Operation:** `pipeline/policy.py → partition`.
- **Inputs:** `clusters`; `publish_threshold` (7), `discard_threshold` (4), `max_stories_per_vendor` (2).
- **Logic:**
  1. `is_duplicate` (and not a permitted update) → **duplicates** (suppressed).
  2. impact ≥ **7** → **breaking** → renders as a **story block**.
  3. impact < **4** → **discard** (`low_impact`).
  4. otherwise → **mid-tier** → renders as a **one-liner**.
  5. **Vendor cap:** within one (section, vendor), breaking clusters past the 2nd are **demoted to mid-tier** (they become one-liners, not discarded). Marked `capped` so enrichment won't silently promote them back.
- **Outputs:** `PolicyResult{ breaking, midtier, duplicates, discard }`. **This is where a story becomes a block or a line.** *Dispositions written for duplicates/discard.*

> **If nothing is breaking and no CVE clears the floor → quiet period, exit `0`.**

---

## Phase D — Enrichment (fill out the story blocks)

### 10. Enrich the renderable clusters
- **Operation:** `pipeline/enrich.py → enrich_clusters`.
- **Inputs:** `renderable` = breaking + non-CVE mid-tier; `enrichment.*` config; set of already-published URLs.
- **Logic:** In descending-impact order, for up to `max_stories_per_section` (6) per section: Brave web search → fetch candidate pages (each screened; enrichment pages fail **closed**) → one LLM summary call producing **headline, TL;DR, bullets, a Source (primary doc) and Coverage URL**. `capped` clusters are skipped so they don't reclaim a block. Best-effort: a cluster that can't be enriched still renders from its raw row.
- **Outputs:** `enrichments` = `{label → Enrichment}`; telemetry (fetch failures, screen drops).

### 11. Post-enrichment re-coverage backstop (2-C)
- **Operation:** `report.py → _apply_recoverage_backstop`; `_collect_backfills`.
- **Logic:** Now that the real headline and canonical URL are known, catch a month-old repost that slipped past Step 8a. A suppressed cluster that nonetheless found a *primary document a published story lacked* is turned into a one-line **source backfill** instead of republishing.
- **Outputs:** `recovered_keys` (marked duplicate); `backfills` = `(fingerprint, headline, url)`.

---

## Phase E — CVE roundup (built in code, not by the LLM)

### 12. Build the CVE stage
- **Operation:** `report.py → _build_cve_stage` → `pipeline/cve.py`.
- **Inputs:** CVE-kind rows (excluding those already in breaking/discard/duplicate); NVD + CVE.org lookups; `cve_cvss_floor` (6.0).
- **Logic:** Look up CVSS scores → apply the floor (KEV always passes; unscored CVEs are **held**, not dropped) → deterministically format the roundup list. Mid-tier CVE clusters publish **only** through this roundup, never as blocks/one-liners.
- **Outputs:** `cve_roundup` text; top-CVE headline (MDX title fallback); published mid-tier CVE clusters (for bookkeeping). *`below_floor` dispositions written.*

---

## Phase F — Render & assemble

### 13. Deterministic render
- **Operation:** `report.py → _render_report` → `pipeline/render.py`.
- **Inputs:** breaking clusters + enrichments → **story blocks**; mid-tier non-CVE clusters → **one-liners**; backfills → advisory lines; the CVE roundup.
- **Logic:** Build each block/line in code (`story_block`, `one_liner`), escaping all untrusted text for Slack mrkdwn. Each piece is prefixed with a `[section: …]` routing tag. Story blocks carry `📄 Source` / `📎 Coverage` / `👁 via`; one-liners carry a single `<link|source>`.
- **Outputs:** rendered blocks + lines + roundup, plus an assembly context (timestamp, enabled-source count).

### 14. LLM assembly + final sanitize
- **Operation:** `report.py → _render_report` → `synthesize` → `render.sanitize_links`.
- **Inputs:** the rendered pieces wrapped in a prompt envelope (blocks/roundup marked **untrusted**).
- **Logic:** The assembly LLM only *arranges* sections under headers and writes the header/footer — it does not author facts or links. Its output is then stripped of leaked section tags, emptied placeholder sections are dropped, and **every link token is re-verified** (`sanitize_links`) — the last deterministic gate before Slack. Empty/`NO_RELEVANT_ITEMS` result short-circuits.
- **Outputs:** the final `report` string.

> **`--dry-run` stops here:** print the report (and a would-be MDX preview), exit without posting.

---

## Phase G — Post to Slack

### 15. Chunk & post
- **Operation:** `report.py → run` → `pipeline/slack.py → post`.
- **Inputs:** `report`; `slack_channel` (`C0123456789`); `SLACK_BOT_TOKEN`.
- **Logic:** Split on section headers into ≤3900-char chunks (multi-chunk gets `(2/3)` prefixes), then `chat_postMessage` each sequentially with link unfurling off.
- **Outputs:** number of messages posted. **A Slack failure exits `3` and marks nothing reported — the batch retries next hour.** ✅ *This is the terminal deliverable.*

---

## Phase H — After the post (bookkeeping)

### 16. MDX mirror to the website
- **Operation:** `report.py → _publish_mdx` → `pipeline/mdx*.py`, `publish.py`.
- **Logic:** Convert the just-posted report to an MDX digest (LLM frontmatter + deterministic body, validated, one retry), commit & push to the `site` site repo. Never raises — Slack already succeeded. Failure here exits `4`.

### 17. Record stories, links, dispositions & prune
- **Operation:** `stories.record_published`, `store.record_story_links`, `store.mark_reported`, prune calls, `store.record_run`.
- **Logic:** Record every published cluster (so future runs can suppress re-coverage), attach backfilled source links, **mark the published rows `reported`**, prune stale stories/links/sightings, and write the run summary (counts, source-rate floors, telemetry).
- **Outputs:** DB reflects this digest as published; run recorded. Return `0` (or `4` if MDX failed).

---

## Why today's digest looks different

The "many items, each on its own line, one link at the end" shape **is the one-liner
renderer** (`render.py → one_liner`): `• *label* (impact) — <link|source>`. One-liners
come from the **mid-tier** bucket at **Step 9**. So a digest dominated by them means
few or no clusters reached the story-block path. The usual causes, in order of likelihood:

1. **Triage impact scores landed below 7** — everything fell between discard (4) and
   publish (7), so it all routed to mid-tier (Step 7 → Step 9).
2. **The per-vendor cap demoted a burst** — e.g. a CISA ICS patch day: many
   near-identical high-impact advisories for one vendor, all but 2 demoted to one-liners
   (`max_stories_per_vendor`, Step 9).
3. **Enrichment produced nothing** — breaking clusters *still* render, but from the raw
   row rather than a full block (Step 10 is best-effort).

Quickest way to tell which: inspect the run summary from Step 17 (`breaking` vs `midtier`
counts) or re-run with `cybersauce run --dry-run` and read the `[section:]`-tagged pieces
before assembly. If the counts show real breaking stories but they still rendered as lines,
the issue is downstream (render/assembly); if `breaking` is ~0, it's triage scoring or the
vendor cap upstream.
