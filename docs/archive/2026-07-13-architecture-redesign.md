# CyberSauce architecture redesign: ingest/screen/consume workers

## Context

CyberSauce today is one synchronous hourly pipeline (`cybersauce run`): fetch ~80 sources → dedupe against a JSON seen-cache → synthesize with an LLM (which also judges discovery candidates inline) → post to Slack. We're evolving it into a self-tuning discovery/curation engine, and a first-principles redesign session (this document; supersedes `no-let-s-refactor-everything-dynamic-crane.md`) settled a new architecture with an explicit trust boundary: a **security screen** through which *all* untrusted input must pass — fetched items, discovery observations, inbox drops, and candidate history. The screen's internal design is deferred, but its seams (call sites, raw→vetted statuses, structural write barrier) are built now, with a promote-everything stub.

Every decision below was made explicitly by the user during the design dialogue. Each process section was individually reviewed and approved.

## Locked decisions

1. **Goals unchanged**: (1) hourly synthesized intel digest to Slack, (2) automatic discovery of candidate sources, (3) curation of candidates into the source list, (4) inbox = a simple inbound text drop (not a messaging platform).
2. **Security layer (design deferred)**: the architecture routes all untrusted input through it; it is the only code path that promotes data from *raw* to *vetted*.
3. **Execution model**: run-once-and-exit CLI subcommands scheduled by Hermes cron. No daemons.
4. **Process decomposition**: ingest/consume split. Ingestion writes only raw state; consumers read only vetted state; the screen is the boundary.
5. **Screen placement**: tail of each ingester — invoked in the same process run on what was just written. Ingesters have no direct write path to vetted state.
6. **State substrate**: single SQLite database (`state/cybersauce.db`, WAL mode). JSON survives only as per-adapter scratch state.
7. **Inbox intake lives inside `discover`**: `cybersauce inbox add <text>` only writes a raw drop row; the daily discover run drains drops.
8. **Concurrency**: full asyncio + shared `httpx.AsyncClient` as the house pattern for bulk network I/O.
9. **Screen(Items) chains directly into report**: fetch→digest latency is only the screen's runtime, no cron offset. Screen(Inbox), Screen(Sources), and Screen(CandidateItems) never trigger report.
10. **v1 discovery adapters**: inbox drain + link_extraction only; graph_crawl and endorsements are drop-ins later.
11. **Human confirm gate on accepts**: an LLM verdict alone can never enable a source; a human flips `approved` → `accepted` via CLI.

## Top-level data flow

```
 INGEST (writes raw)          SCREEN (raw→vetted)           CONSUME (reads vetted)
 ─────────────────           ───────────────────           ──────────────────────
 fetch    (hourly)  ────►  Screen(Items)    ──chains──►  report → Slack
 discover (daily)   ────►  Screen(Sources)  ──┐
   └─ inbox drain   ────►  Screen(Inbox)    ──┴───────►  curate (daily) → verdicts
 curate history fetch ──►  Screen(CandidateItems) ─┘         │
                                                    human gate ──► source list
                    └────── state/cybersauce.db (SQLite, WAL) ──────┘
```

| Cron entry | Cadence | Role |
|---|---|---|
| `run` | hourly | fetch → raw items → Screen(Items) → chains report → Slack |
| `discover` | daily | adapters + inbox drain → raw observations → screen → vetted candidates |
| `curate` | daily, after discover | evaluate pending candidates → verdicts → `approved` awaiting human |

Standalone subcommands: `fetch` (ingest only), `report` (manual digest/retry), `inbox add <text>`, `candidates list|approve|reject`.

## Per-process designs (each individually APPROVED)

### Process 1: `fetch` (hourly)

**Job:** get every enabled source's items into the database as vetted rows. Nothing else — no LLM, no Slack, no discovery logic.

1. **Load sources** — `sources.yaml` merged with accepted candidates from the db (`candidates.status='accepted'`), replacing the `discovered.json` merge.
2. **Fetch concurrently** — one shared `httpx.AsyncClient` (HTTP/2, honest bot UA), `asyncio.gather` under a global semaphore (16) plus **per-host locks** (generalizes the existing Reddit serialization to Mastodon instances and anything else). Fetcher signature: `async def (Source, Config, client) -> list[Item]`. Registry pattern (`@fetcher("rss")`) stays. CISA's curl fallback becomes `asyncio.create_subprocess_exec`. Per-source failures are collected, never fatal.
3. **Insert raw** — `INSERT OR IGNORE` into `items` with `status='raw'`, keyed by the existing `item_key()`. Idempotent: re-running fetch never duplicates. `raw_html` stored on the row (link-extraction needs it), pruned by retention.
4. **Screen (tail)** — promotes this run's new raw rows to `vetted`/`quarantined` (stub promotes everything). In the hourly `run` entry, completion chains into report; the standalone `fetch` subcommand stops here.
5. **Record the run** — a `runs` row (kind `fetch`: timestamp, per-source counts, error list) so report builds source-health context cross-process.

Moves out: seen/reported bookkeeping → report; candidate extraction → discover. Exit codes: 0 success (per-source errors are data), 1 config. Stdout: the per-source health table (current `cmd_fetch` output).

### Process 2: `report` (chained from Screen(Items); standalone for manual runs)

**Job:** turn vetted-but-unreported items into a synthesized Slack digest.

**Trigger:** invoked in-process by Screen(Items) at the end of hourly `run`; also `cybersauce report` manually. Never triggered by the other screens.

1. **Select** — items with `status='vetted' AND disposition='pending' AND first_seen >= now − freshness_window` (config `report_freshness_hours`, default 48). Older pending items are marked `expired` in the same transaction — age-cutoff backlog policy: post-outage digests cover only fresh news; skipped items stay auditable. Selection is by db state, not "what this run fetched" — a failed report is automatically retried next hour.
2. **Quiet period** — no eligible items → log, record run, exit 0.
3. **Build context** — reuse `report_context.build_context`: items, skipped/expired counts, enabled-source count, source health from the latest fetch `runs` row. Prompt template loses `{candidates_block}` and the verdicts fence; `parse_response` simplifies to fence-stripping + truncation guard.
4. **Synthesize** — existing OpenRouter client pattern, sync (one LLM call needs no asyncio).
5. **Post** — existing `slack.post` chunked delivery. On success, mark batch `disposition='reported'` in one transaction. `NO_RELEVANT_ITEMS` sentinel → mark reported (considered-and-dismissed), post nothing.
6. **Record run** — `runs` row (kind `report`).

Failures: LLM → exit 2, Slack → exit 3, propagated as the chained `run` process's exit code so Hermes sees them; nothing marked reported, next hourly run retries. `--dry-run` prints and marks nothing.

### Process 3: `discover` (daily, incl. inbox drain)

**Job:** produce and refresh candidate sources from the vetted archive and inbox drops. Never edits the source list, never posts.

**Adapter framework** (`discovery/` package, mirrors the fetcher registry): `@adapter("name")` registry; `async def (ctx: DiscoveryContext) -> list[Observation]`; failures logged, non-fatal. `DiscoveryContext`: config, sources, db handle, shared client, per-adapter scratch state, dry-run flag. `Observation`: platform kind (`rss|reddit|twitter|mastodon|bluesky`), handle, canonical URL, provenance, one human-readable evidence string, optional weight. Config: `discovery:` section, per-adapter `enabled:` + params; unknown adapter names fail at config load (mirrors `SOURCE_TYPES` validation).

**v1 adapters** (graph_crawl, endorsements = documented drop-ins later):
1. `link_extraction` — port of `pipeline/discovery.extract_candidates` (Twitter/Reddit/feed regexes, byline + vanity-link suppression), reading **vetted** items newer than its scratch cursor.
2. `inbox` — drains unprocessed drops: parse into URL / bare domain / handle; resolve (feed autodiscovery, byline + rel-me harvest, platform resolution); one drop may emit several observations, provenance `inbox`.

**Flow:** run enabled adapters concurrently → `observations` rows `status='raw'` → **Screen(Sources)/Screen(Inbox)** promote to vetted (no report chaining) → **merge** vetted observations into `candidates` (canonical-URL dedupe against the known-source URL set — centralize the builder inlined in `cli.py`; observations attach by FK as the evidence trail) → **promote** `seen`→`pending` by per-provenance thresholds (`link` ≥ 2 distinct article sightings; `inbox` immediate; thresholds in config so future adapters bring their own) → record run, per-adapter stdout summary. Exit 0 / 1 config.

**Candidate lifecycle:** `seen → pending → approved → accepted | rejected`, plus `deferred_until` for curate's "not enough history yet". Platforms without a fetcher (twitter today, bluesky until built) can be accepted but merge parked-disabled (existing nitter pattern).

### Process 4: `curate` (daily, after discover)

**Job:** evaluate pending candidates against the corpus and produce verdicts. It recommends; a human enables.

For each `pending` candidate plus `deferred` past `deferred_until`, up to `curation.max_per_run` (default 10, caps LLM spend):
1. **History fetch** — provisional `Source` from the candidate (port of `_source_record`), ~30 days / ≤50 posts via ordinary fetchers, house async pattern.
2. **Screen** — Screen(CandidateItems) vets history before any metric or prompt sees it; staged in `candidate_items` keyed to candidate (auditable, pruned, never mixed into the report corpus). Quarantined posts recorded as a negative signal.
3. **Metrics vs vetted corpus**: *overlap rate* (normalized-URL match, shared outbound links, `difflib.SequenceMatcher` title similarity — no embeddings in v1); *novelty rate*; *scoop rate* (candidate published before our earliest sighting — strongest accept signal); *cadence*.
4. **Verdict** — dedicated LLM call (`prompts/curate.md`, OpenRouter client pattern) given metrics, evidence trail, provenance, ~5 sample screened posts → JSON `{verdict: accept|reject|defer, reason}`. Inbox provenance = user-vouched. History-fetch failures auto-reject with reason, no LLM call.
5. **Apply** — accept → `status='approved'` (awaiting human, not live); reject → terminal; defer → `deferred_until = +14 days`.
6. **Curation summary to Slack** — one line per verdict via `slack.post`, listing approvals with the confirm command.

**Human confirm gate:** `cybersauce candidates list` / `approve <id>` / `reject <id>`; approve flips `approved`→`accepted`; `load_sources()` merges accepted candidates from the db. Exit: 0 ok/nothing pending, 1 config, 2 LLM failure (unevaluated stay pending). `--dry-run` prints metrics + would-be verdicts, persists nothing.

## Cross-cutting design

### SQLite schema (`store.py`, stdlib sqlite3, WAL)

```sql
items(key TEXT PRIMARY KEY, source, title, link, summary, raw_html,
      published TEXT, first_seen TEXT,               -- ISO-8601 UTC
      status TEXT DEFAULT 'raw',                     -- raw|vetted|quarantined
      disposition TEXT DEFAULT 'pending');           -- pending|reported|expired

candidates(id INTEGER PRIMARY KEY, kind, handle, url UNIQUE,
           status TEXT DEFAULT 'seen',               -- seen|pending|approved|accepted|rejected
           deferred_until TEXT, first_seen TEXT, verdict_reason TEXT);

observations(id INTEGER PRIMARY KEY, candidate_id REFERENCES candidates(id),
             provenance, platform_kind, handle, url, evidence, observed_at,
             status TEXT DEFAULT 'raw');             -- raw|vetted|quarantined

inbox_drops(id INTEGER PRIMARY KEY, text, added_at, via,
            processed INTEGER DEFAULT 0);

candidate_items(id INTEGER PRIMARY KEY, candidate_id, title, link, summary,
                published, fetched_at, status);      -- vetted|quarantined

runs(id INTEGER PRIMARY KEY, kind, at, summary TEXT); -- kind: fetch|report|discover|curate; summary JSON
```

Store API groups: items (insert raw / promote / select-for-report / mark disposition / prune), candidates (+observations merge, promote, verdicts, gate flips), inbox, candidate_items, runs. **Write barrier:** only the screen module gets the promote functions — enforce by module boundary (promote lives in `screen/`, not exported from `store`'s public surface).

### Module layout

```
src/cybersauce/
  models.py            # Item, Source, Candidate, Observation, Config (extended)
  config.py            # + discovery:/curation: sections; load_sources merges db-accepted candidates
  store.py             # SQLite schema + all table APIs + one-time JSON migration
  screen/__init__.py   # security screen stub: the only caller of promote; screen_items/
                       #   screen_observations/screen_candidate_items entry points
  cli.py               # run, fetch, report, discover, curate, inbox add, candidates …
  workers/
    fetch.py, report.py, discover.py, curate.py
  fetchers/            # all async; registry unchanged in shape
  discovery/
    __init__.py        # @adapter registry, DiscoveryContext, Observation
    link_extraction.py # ported from pipeline/discovery.py
    inbox.py
  curation/
    evaluate.py        # history fetch + metrics
    verdict.py         # LLM verdict call + parsing
  pipeline/            # slack.py, synthesize.py stay; dedupe.py shrinks to item_key();
                       #   pipeline/discovery.py deleted
  state.py             # JSON helpers stay (adapter scratch only)
prompts/
  report.md            # candidates block + verdicts fence removed
  curate.md            # NEW
```

### Config additions (config.yaml)

`report_freshness_hours: 48`, `items_retention_days: 90`, `discovery:` (per-adapter blocks: `link_extraction: {enabled, min_sightings: 2}`, `inbox: {enabled}`), `curation:` (`max_per_run: 10`, `history_days: 30`, `title_similarity: 0.6`, optional model override). Existing required keys unchanged.

### Migration (one-time, in `store.py` on first open)

- `seen_cache.json` entries → `items` rows (`status='vetted'`, `disposition='reported'`) so nothing re-posts.
- `discovered.json` entries → `candidates` (+ one observation per sighting, provenance `link`).
- Old JSON files left in place (harmless); README notes they're obsolete.

### Tests (network-free; `httpx.MockTransport` + `pytest-asyncio`)

- Updated: `test_fetchers.py` (async), `test_dedupe.py` → `test_store.py` (insert/promote/report-selection/expiry/prune/migration), `test_synthesize.py` (verdict parsing removed), `test_discovery.py` (adapter-based), `test_config.py` (new sections).
- New: `test_report.py` (selection window, sentinel, failure→retry semantics), `test_inbox.py` (URL/domain/handle parsing, drop draining), `test_curate.py` (seeded corpus → overlap/novelty/scoop metrics; verdict parsing; defer/reject/approve flows; auto-reject on dead feed), `test_screen.py` (stub promotes; write-barrier surface).

## Verification

1. `uv run pytest` — full suite green.
2. `uv run cybersauce fetch` — per-source health table; `state/cybersauce.db` populated with vetted items (`sqlite3 state/cybersauce.db "select status, count(*) from items group by status"`), no Slack post.
3. `uv run cybersauce run --dry-run` — report prints, no candidates block, nothing persisted.
4. `uv run cybersauce run` — post lands in Slack; second run within the hour posts nothing new (dedupe + disposition).
5. `uv run cybersauce inbox add <blog URL>` then `discover --dry-run` (observations print) then `discover` — candidate appears `pending` with inbox provenance.
6. `uv run cybersauce curate --dry-run` — metrics + would-be verdicts; real run → Slack curation summary, candidate `approved`.
7. `uv run cybersauce candidates approve <id>` — next `run` fetches the new source (visible in health table).

## Implementation order

- **Phase 1 (load-bearing):** `store.py` + migration, screen stub, async fetcher conversion, fetch/report worker split with chaining. `run`'s observable Slack output unchanged except the candidates machinery disappears.
- **Phase 2:** discovery framework + link_extraction + inbox add/drain + discovered.json migration.
- **Phase 3:** curate + candidates gate CLI + `prompts/curate.md` + curation Slack summary.

Explicitly deferred (framework leaves seams): real security screen internals, graph_crawl, endorsements, Bluesky fetcher, story-seeded search, scoring/probation engine.
