# TinyFish Search Provider + Fetch Fallback — Implementation Plan

**Goal:** Add TinyFish as (a) a switchable **search provider** for the enrichment/backfill
seams and (b) a **host-scoped fetch fallback** used only where the native `fetch_readable`
path fails. Both are config-gated and **default OFF** — with the toggles unset, this change
is a no-op and the pipeline behaves exactly as today.

**Evidence this is worth doing** (measured, not claimed — `a throwaway probe repo`,
`docs/findings.md` + `docs/rollout-pilot.md`, replicated on two corpora):
- **Search:** TinySearch recall@5 2.15× Brave on CyberSauce (1.58× on the Rollout sibling),
  MRR ~1.8×, zero errors and zero variance across 3 reps. Adopt.
- **Fetch:** TinyFetch rescues about half the native failure set (23/46 on CyberSauce) —
  anti-bot / 403 / non-HTML / timeout. It returns **bare URLs with no anchor text, no
  sentence and no source DOM**, so the citation channel (`source_candidates` /
  `story_links.role='original'`) **cannot** be reproduced on a page it fetches. That is a
  binary gate, not a trade-off: **fallback-only, never a replacement.**

**Tech Stack:** Python 3.10+, `httpx`, `BeautifulSoup`, `pytest`. **No new dependencies.**

---

## Global Constraints

- **You cannot execute Python in this environment.** The container has no usable Python
  runtime (no `pytest`, and interpreter execution is refused). Do **not** try to run the
  suite, `compileall`, or `ruff`; a denied probe means "stop probing", not "retry". You
  **write** the code and the tests and keep them self-consistent by reading. In your summary
  state plainly that you could not execute the tests. The orchestrator runs the suite on the
  host and will send back the real failures — expect one or more review rounds.
- **Suite baseline: 943 passed, 4 deselected, 1 xfailed.** Run
  `.venv/bin/pytest -q` (repo root). It must stay green, plus the new tests.
- **Screening is mandatory on every fetched page**, fallback included. Third-party page
  text enters the pipeline only through the existing `screen.screen_text(..., kind="enrichment_page")`
  gate, which **fails CLOSED**: a screener crash, a quarantine verdict, or an engine-reported
  outage DROPS the page. Do not add a path that returns fallback text without screening.
- **Nothing in enrichment may raise out of the stage.** `enrich_cluster` catches and degrades.
  Every new call is best-effort; a provider failure returns `None` / `[]`, never raises.
- **The API key is never logged, embedded in an error, or written to a file.** Read it from
  the environment with `require_env("TINYFISH_API_KEY")`; the client must redact it from any
  error string.
- **Comments carry reasoning and measurements, not restatements.** Match the existing density.
- **No network in tests.** Every test injects a fake transport. A test that calls the real
  TinyFish API or the real network is wrong.
- **Config-gated, default off.** `search.provider` defaults to `brave` and
  `enrichment.fetch_provider` defaults to `native`. A run with today's `config.yaml` must be
  byte-for-byte behaviourally identical (same call sites, same results).

---

## The external contract (fixed — do not re-derive)

TinyFish has two REST endpoints. This shape is **verified** by a throwaway probe client
(`a throwaway probe client`) which ran 900 search requests and 400 fetches
with zero errors.

**Auth:** header `X-API-Key: <key>` on both. Key env var: `TINYFISH_API_KEY`.

**Search** — `GET https://api.search.tinyfish.ai`
```
params:  {"query": "<q>", "location": "US"}
200 body: {"results": [{"url": ..., "title": ..., "snippet": ...}, ...]}
```
No `count` or `freshness` parameter. Client trims to `count` locally.
Limits: **30 req/min**.

**Fetch** — `POST https://api.fetch.tinyfish.ai`
```
json: {"urls": [<1..10 urls>], "format": "html", "links": true, "ttl": 0,
       "per_url_timeout_ms": 30000}          # 1..110000
200 body: {"results": [...], "errors": [...]}
```
Limits: **150 urls/min**, **1000 urls/day**, p95 wall-clock ~10 s per URL.
`results[].*` content field name — **probe `@tinyfish-probe.md` facts**: the probe client
returns `results` opaque (`body.get("results")`); the content key must be read defensively
(try `content`, then `text`, then `markdown`; if none, treat the item as a failure). Do NOT
invent a key.
`links:true` returns bare URLs only — no anchor, no sentence. That is why the fallback page
carries `links=[]`.

---

## Design

### Config surface (new keys, all optional)

`config.yaml`:
```yaml
search:
  provider: brave            # brave | tinyfish   (default brave)
  tinyfish_count: 5          # results requested (default 5, matches today's Brave count)

enrichment:
  fetch_provider: native     # native | native+tinyfish_fallback   (default native)
  tinyfish_fetch_daily_budget: 500   # urls/day ceiling well under the 1000 API cap
```

- `models.Config` gains `search: dict` (default `{}`); `config.py` builds it as
  `{**_DEFAULT_SEARCH, **(data.get("search") or {})}` with
  `_DEFAULT_SEARCH = {"provider": "brave", "tinyfish_count": 5}`.
- `enrichment` is already a free-form dict (`data.get("enrichment") or {}`), so its two new
  keys need no `Config` change — read them with `config.enrichment.get(...)` and a default.
- Validate the enum values in `load_config` (unknown `search.provider` / `fetch_provider`
  ⇒ `ConfigError`), consistent with how `discovery` adapters are validated. Do not silently
  accept a typo.

### Search dispatch

`pipeline/websearch.py` keeps its public surface (`search`, `SearchResult`, `is_paywalled`,
`strip_paywalled`). `search()` becomes a dispatcher; the existing Brave body moves to
`_search_brave(...)` unchanged:

```python
def search(query: str, client: httpx.Client, count: int = 5,
           freshness: str = "pm", config: Config | None = None) -> list[SearchResult]:
    provider = (config.search.get("provider") if config else "brave") or "brave"
    if provider == "tinyfish":
        return _search_tinyfish(query, count, config)
    return _search_brave(query, client, count, freshness)
```

- **`config` is threaded to both call sites** (`pipeline/enrich.py` and
  `discovery/backfill.py`), which already hold a `Config`. Adding a keyword arg with a
  default keeps `search(query, client)` callers (and tests) working.
- **Freshness caveat, documented in the docstring:** TinySearch has no recency filter. On
  the tinyfish arm the Brave `freshness="pm"`/`BACKFILL_FRESHNESS` widening has no analogue;
  the downstream recency gate (`_gate_recency`) is the only bound. State this in the module
  docstring rather than silently accepting it.
- **Process-wide rate limiter** (30 req/min) in `tinyfish.py`, so a backfill loop of N rows
  is throttled rather than 429-storming. Reuse the injectable-clock `RateLimiter` pattern.
- Best-effort: any `ProviderError` → `[]` (mirrors Brave's failure semantics).

### Fetch fallback

`pipeline/enrich.py`:

1. **Refactor, don't duplicate.** Extract the screening block of `fetch_readable` into
   `_screen_page(text: str, url: str, config: Config) -> bool` (returns True only when the
   page survives every gate and records the same `_record_drop` evidence on failure), and
   the trim into the caller. `fetch_readable` keeps its exact current behaviour and stays the
   native path.
2. **New `fetch_readable_with_fallback(url, client, config) -> Page | None`:**
   ```
   page = fetch_readable(url, client, config)      # native
   if page is not None: return page                # citations preserved; fallback never runs
   if not fallback_enabled(config): return None
   if not _budget_available(config): return None    # daily ceiling
   text = _tinyfish_fetch_text(url)                 # None on any failure
   if text is None: return None
   if not _screen_page(text[:PAGE_CHARS], url, config): return None
   _budget_consume()
   return Page(text=text[:PAGE_CHARS], links=[], published=None)
   ```
3. **Call site:** the page loop in `enrich_cluster` (`enrich.py:252`) switches from
   `fetch_readable(...)` to `fetch_readable_with_fallback(...)`. **`links=[]` on a fallback
   page is the accepted cost** — comment it with the probe client measurement (bare URLs, no
   anchor/sentence ⇒ no `original_source_url` from that page).
4. **Daily budget** via the existing `kv` helpers (`store.kv_get` / `kv_set`): key
   `tinyfish_fetch_budget:<YYYY-MM-DD>`, value = urls consumed. Reset implicitly by the date
   in the key. This caps a bad day before it hits TinyFish's 1000/day.
5. **Host scope:** fire only on native failure (that IS the host scope — 403/bot-block/
   timeout/non-HTML). Do not pre-emptively route hosts to TinyFish.

### New module `pipeline/tinyfish.py`

Mirror the probe client's proven transport (it is already correct — port it, don't
reinvent): `ProviderError`, injectable `RateLimiter`, `send_with_retry` with 429/5xx backoff
honouring `Retry-After`, `build_search_request`, `build_fetch_request`, and a `TinyFishClient`
with `search()` / `fetch()`. Differences from the probe client: read config via the pipeline's
`Config`, and the module owns the two process-wide limiters. Key from
`require_env("TINYFISH_API_KEY")`.

---

## Tasks

### Task 1 — `pipeline/tinyfish.py` (the client)
**Files:** Create `src/cybersauce/pipeline/tinyfish.py`; Test `tests/test_tinyfish.py`.
**Produces:** `TinyFishClient.search(query, count) -> list[SearchResult-compatible dicts]`,
`TinyFishClient.fetch(urls, fmt="html", links=True, ttl=0) -> dict`.
- [ ] Tests first: request shape (method/url/headers/params/body) exactly per "the external
      contract"; `X-API-Key` present and the key never appears in any raised message; 429
      honours `Retry-After` and counts retries; 5xx retries then raises; 200-with-non-JSON
      raises `ProviderError`; search trims to `count`.
- [ ] Implement against an injected transport. No network.
- [ ] Verify: `.venv/bin/pytest tests/test_tinyfish.py -q`.

### Task 2 — search provider dispatch
**Files:** Modify `src/cybersauce/pipeline/websearch.py`, `src/cybersauce/pipeline/enrich.py`,
`src/cybersauce/discovery/backfill.py`, `src/cybersauce/models.py`,
`src/cybersauce/config.py`; Test `tests/test_websearch.py`, `tests/test_config.py`.
- [ ] Tests: `provider=brave` (and unset) calls the Brave URL — byte-identical to today;
      `provider=tinyfish` calls TinySearch and maps results to `SearchResult`; provider
      failure returns `[]`; unknown provider raises `ConfigError` at load.
- [ ] Thread `config=` into both call sites; keep the default arg so existing tests pass.
- [ ] Verify: full suite green.

### Task 3 — screened fetch fallback + budget
**Files:** Modify `src/cybersauce/pipeline/enrich.py`; Test `tests/test_enrich.py`,
`tests/test_quarantine.py`.
- [ ] Tests: native success ⇒ TinyFish never called (assert the fake client was not used);
      native `None` + fallback on ⇒ TinyFish called, text screened, `Page(text, links=[])`
      returned; fallback text that the screener quarantines ⇒ `None` and `_record_drop`
      called; fallback disabled ⇒ `None`; budget exhausted (kv at ceiling) ⇒ not called;
      TinyFish error ⇒ `None`, no raise.
- [ ] Refactor `fetch_readable` into `_screen_page` + native path with **no behaviour change**
      (existing `test_enrich` / `test_quarantine` must pass untouched).
- [ ] Verify: full suite green.

### Task 4 — docs + config comments
**Files:** Modify `config.yaml` (commented examples of the new keys, defaults shown),
`README.md` (one short subsection: provider toggles + the fallback's citation cost).
- [ ] Verify: `uv run --directory . cybersauce config` loads; suite green.

---

## Definition of done

1. `.venv/bin/pytest -q` → **943+ passed, 4 deselected, 1 xfailed**, no regressions.
2. New tests cover every bullet above; **no test touches the network**.
3. With `search.provider`/`enrichment.fetch_provider` unset, behaviour is unchanged
   (existing tests prove this).
4. `git log --oneline` on the feature branch shows the work committed (not merely staged).
5. Return a summary listing files changed, the exact new config keys, and the test count.

## Explicitly OUT of scope (do not do)
- Replacing `fetch_readable` with TinyFish on any host where native succeeds.
- Reconstructing citations from TinyFish `links` (measured: impossible).
- Wiring TinyFish into `discover` (regex-only, no LLM, no search) or the screening layer.
- Shadow-mode / A-B plumbing (the A/B was already run; this is the adoption).

## What the harness CANNOT do (orchestrator runs these on the host)
The container has no network and no `.env` key. After landing, the orchestrator runs:
- a live TinySearch query through the new client (real key) → ≥1 `SearchResult`;
- a live TinyFetch fallback on a real native-failing URL → screened `Page(text, links=[])`;
- `report --dry-run` with toggles **off** (unchanged) and **on** (clean exit, `EXIT_MDX != 4`).
