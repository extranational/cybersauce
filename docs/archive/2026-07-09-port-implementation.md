# CyberSauce Port — Implementation Plan

Spec: `docs/superpowers/specs/2026-07-09-cybersauce-port-design.md` (approved 2026-07-09).
Source material: Manus export in `site/docs/cyber-intel/` — port from, then leave untouched.

**Goal:** `uv run cybersauce run` executes fetch → dedupe → discover → synthesize → post and exits; `--dry-run` prints instead of posting.

**Conventions for all tasks:** Python ≥3.11, `src/` layout, type hints, `pathlib` everywhere, no fixed UTC offsets (`zoneinfo`), no `%-d`/`%-I` strftime, secrets from env only. Commit after each task.

---

## Task 1: Project skeleton + config loading

**Files:** `pyproject.toml`, `.gitignore`, `.env.example`, `config.yaml`, `sources.yaml`, `src/cybersauce/{__init__,models,config}.py`, `tests/test_config.py`

- `pyproject.toml`: uv project, deps `httpx feedparser beautifulsoup4 pyyaml openai slack-sdk python-dotenv`, dev group `pytest`, script `cybersauce = "cybersauce.cli:main"`.
- `models.py` dataclasses:
  - `Item(source, title, link, summary, raw_html, published: datetime|None)`
  - `Source(name, type, url, enabled=True, tags=[], extra: dict={})` — `extra` carries type-specific bits (e.g. nitter handle).
  - `Candidate(kind, handle, url, sightings: list[str], first_seen, status)` — status: `pending|accepted|rejected`.
- `config.py`: `load_config(root) -> Config` reading `config.yaml` (slack channel id, openrouter model + base_url, lookback_hours, nitter_instances list, report timezone) and `load_sources(root) -> list[Source]` merging `sources.yaml` with accepted entries from `state/discovered.json`. Missing env vars (`OPENROUTER_API_KEY`, `SLACK_BOT_TOKEN`) raise `ConfigError` naming the variable — but only checked at the point of use so `--dry-run`/fetch-only work without Slack creds.
- `sources.yaml` content: port the 47 RSS feeds from `fast_fetch.py`, the Tenable Connect entry (`type: tenable_connect`), the 15 Mastodon seed accounts (`type: mastodon`), 16 X seeds (`type: nitter`, `enabled: false` by default — flipped on once instance rotation proves out), and seed subreddits `r/netsec`, `r/cybersecurity` (`type: reddit`).
- Tests: valid load round-trips; unknown `type` rejected; duplicate source names rejected; missing config keys produce named errors.

## Task 2: Fetchers

**Files:** `src/cybersauce/fetchers/{__init__,rss,mastodon,reddit,nitter,tenable_connect}.py`, `tests/test_fetchers.py`, `tests/fixtures/*`

- `fetchers/__init__.py`: `FETCHERS: dict[str, Callable[[Source, Config], list[Item]]]`; registration via decorator; `fetch_all(sources, config) -> tuple[list[Item], list[str]]` running a `ThreadPoolExecutor(max_workers=16)`, catching per-source exceptions into the error list.
- `rss.py`: `httpx.get(url, follow_redirects=True, timeout=10, headers={"User-Agent": UA})` where `UA = "cybersauce/0.1 (+rss digest bot)"` — the honest-bot UA; the spoofed browser UA is what got blocked in testing. Parse with `feedparser`, take entries[:20], strip HTML from summary via BeautifulSoup (`[:800]`), parse published via `*_parsed` attrs → aware UTC datetime. Items with no parse-able date pass through (treated as new; dedupe protects repeats). Feed-level parse failure (bozo + no entries) is an error.
- `mastodon.py` / `reddit.py`: URL derivation only (`https://{instance}/@{user}.rss`, `https://www.reddit.com/r/{sub}/.rss`), then delegate to the rss fetcher. Source name becomes the item source tag.
- `nitter.py`: for each configured instance in order, try `https://{instance}/{handle}/rss`; first success wins; all-fail returns error `"nitter: all instances failed for @handle"`. 5s timeout per instance.
- `tenable_connect.py`: direct port of the `__NEXT_DATA__` token + LiQL query flow from `fast_fetch.py`, on httpx. Keep the graceful `(source, [], reason)` degradation.
- Fixtures: capture one real response per type once (script it against live endpoints, save to `tests/fixtures/`), tests parse fixtures with httpx mocked (`httpx.MockTransport`). No network in tests.

## Task 3: Dedupe

**Files:** `src/cybersauce/pipeline/dedupe.py`, `src/cybersauce/state.py`, `tests/test_dedupe.py`

- `state.py`: `load_json(path, default)` / `save_json(path, data)` with UTF-8 and parent-dir creation; all state under `root/state/`.
- `dedupe.py`: port `_item_key` (normalize URL: lowercase, strip fragment, trailing slash, `utm_*`/`ref` params; fallback `"title:" + sha1(title.lower())`), `load_seen_cache` (prune >14 days), `filter_new(items, cache) -> (new_items, pending_keys)`. Persisting pending keys happens in the CLI *after* successful post — same ordering as the Manus version.
- Tests: utm-stripped URLs collide; fragment/slash variants collide; title fallback works; expiry prunes; second pass returns zero.

## Task 4: Discovery

**Files:** `src/cybersauce/pipeline/discovery.py`, `tests/test_discovery.py`

- `extract_candidates(items) -> list[Candidate]`: regexes ported from `synthesize_and_post.py` for X + Reddit links, plus `<link rel="alternate" type="application/rss+xml">` and visible `.rss`/`/feed` hrefs in `raw_html` for RSS candidates. Reuse the `TWITTER_SKIP` set.
- Prefilter in `update_sightings(candidates, state) -> list[Candidate]`:
  - track sightings per candidate URL in `state/discovered.json` (`{url: {kind, handle, sightings: [article_urls], status}}`);
  - a candidate becomes `pending` (proposed to the LLM) only when sighted in **≥2 distinct article URLs**;
  - hard-drop heuristics: handle equals the article's own domain name (vanity self-link), handle appears in >30% of a single source's items (byline pattern), already-known source URLs.
- `apply_verdicts(verdicts, state)`: set `accepted`/`rejected`; accepted entries gain a generated `Source` record (kind→type mapping; X handles map to `nitter` type, created disabled if nitter is globally disabled).
- Tests: byline suppression, 2-sighting threshold, verdict application, rejected stays rejected (never re-proposed).

## Task 5: Synthesis + prompt template

**Files:** `prompts/report.md`, `src/cybersauce/pipeline/synthesize.py`, `src/cybersauce/report_context.py`, `tests/test_synthesize.py`

- `prompts/report.md`: cleaned port of the Manus prompt — technical sections only (drop M&A/product-launch/industry), computed `{source_count}`, `{timestamp}` (from `zoneinfo` config tz, manual 12-hour formatting — no `%-I`), `{items_json}`, `{errors}`, `{candidates_block}`, keep the strict relevance filter and `NO_RELEVANT_ITEMS` sentinel, add: "After the report, output a fenced ```json block: {\"verdicts\": [{\"url\":…, \"verdict\": \"accept\"|\"reject\", \"reason\": …}]} for each candidate listed. Empty list if none."
- `report_context.py`: builds the template dict; truncates items JSON at 28,000 chars; formats candidate block ("Proposed new sources — judge each: …").
- `synthesize.py`: OpenAI SDK client with `base_url` from config (default `https://openrouter.ai/api/v1`), model from config, `max_tokens=2000, temperature=0.3`. `parse_response(text) -> (report: str, verdicts: list[dict])`: split on the trailing ```json fence; malformed/absent JSON → `(full_text_minus_fence, [])` and a warning — report still usable, candidates stay pending.
- Tests: template renders with all placeholders (no `{` leftovers); parse_response on well-formed, missing, and malformed JSON; timestamp formatting on a fixed datetime (no platform-specific strftime).

## Task 6: Slack + CLI + wiring

**Files:** `src/cybersauce/pipeline/slack.py`, `src/cybersauce/cli.py`, `tests/test_slack_chunking.py`, `README.md`

- `slack.py`: `post(report, channel, token)` via `slack_sdk.WebClient.chat_postMessage`. `chunk(report, limit=3900) -> list[str]`: split on section-header lines (emoji-prefixed `*HEADER*` lines), pack greedily; hard-split any single oversized section on newlines. First message gets the header, subsequent chunks post in thread? No — sequential channel messages, numbered `(2/3)` suffix. Tests cover chunk boundaries and the ≤limit invariant.
- `cli.py` (argparse, subcommands):
  - `run [--dry-run]`: full pipeline per spec flow; `--dry-run` prints report + verdicts to stdout, persists nothing;
  - `fetch [--source NAME]`: fetch and print item count per source (the feed-health check);
  - exit codes: 0 success/quiet-period, 1 config error, 2 LLM failure, 3 Slack failure — stderr message for Hermes.
  - Force UTF-8 stdout: `sys.stdout.reconfigure(encoding="utf-8")` at entry.
  - Persist ordering: post → seen-cache update → discovered.json update → `last_run.json` (timestamp, counts, errors).
- `README.md`: setup (`uv sync`, `.env` from example), Slack app scopes needed (`chat:write`), the Hermes command line (`uv run --directory <repo root> cybersauce run`), how to add a source, how discovery works.

## Task 7: Live verification

No new files. With real keys in `.env`:

1. `uv run cybersauce fetch` — expect ~45+/49 sources healthy; investigate any that failed in the 2026-07-09 test run (Check Point, CyberScoop, Avast, Google properties, Dark Reading) and disable truly bot-walled ones in `sources.yaml` with a comment.
2. `uv run cybersauce run --dry-run` — full pipeline, inspect report quality + verdict JSON.
3. `uv run cybersauce run` — real Slack post to #digests; verify rendering (mrkdwn links, chunking).
4. Second `run` immediately — expect quiet-period exit 0, no duplicate post.
5. Commit final state; tag `v0.1.0`.

---

**Explicitly not in this plan** (per spec): business-news source tier, paid X API, web UI, SQLite, async rewrite, deep prompt redesign, Hermes-side scheduling.
