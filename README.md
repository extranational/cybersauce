# CyberSauce

[![tests](https://github.com/extranational/cybersauce/actions/workflows/tests.yml/badge.svg)](https://github.com/extranational/cybersauce/actions/workflows/tests.yml)

A cybersecurity news intelligence pipeline. It pulls ~80 sources (RSS, Mastodon, Reddit, X via Nitter, Tenable Connect, InfraTrust, WordPress, the CISA KEV catalog), screens every fetched item for prompt-injection content before any model sees it, triages and clusters stories with a cheap LLM pass, enriches the ones worth publishing by tracing each back to its original source, and posts a digest to Slack and to a static site as MDX. It also finds new sources on its own (from article links, web-search hits and inbox drops), has an LLM judge them against the existing corpus, and never adds one without a human approving it. Every subcommand runs once and exits, so a scheduler drives it.

> **Snapshot.** This repository is a frozen public copy of a private system that runs in production. This repo is not maintained. The code is available under the [MIT License](LICENSE). Company-specific names, infrastructure and captured feed content were removed or replaced throughout the history; the test fixtures are synthetic.

## Engineering highlights

- **One door from untrusted to trusted.** Everything fetched lands as `raw`. Only the screen ([`src/cybersauce/screen/`](src/cybersauce/screen/)) can move a row to `vetted` or `quarantined`, and a structural test ([`tests/test_screen.py`](tests/test_screen.py), [`tests/redteam/test_paths.py`](tests/redteam/test_paths.py)) fails the build if any other module calls the promote functions. Design: [`docs/archive/2026-07-13-architecture-redesign.md`](docs/archive/2026-07-13-architecture-redesign.md).
- **Content segregation on every LLM call.** [`segregation.py`](src/cybersauce/segregation.py) puts trusted instructions in the system message and untrusted text between per-session random delimiters; `synthesize()` refuses a plain string, and a source-tree test pins the trust classification of every prompt placeholder at every call site.
- **A red-team harness with measured numbers.** [`tests/redteam/`](tests/redteam/) runs attack seeds through mutation transforms (encodings, homoglyphs, splitting) to measure recall per attack family, replays a sample of recorded screening verdicts as a false-positive gate (synthetic in this snapshot), and [`scripts/tuning_grid.py`](scripts/tuning_grid.py) sweeps threshold × weight so screen tuning is decided by evidence. Design: [`docs/superpowers/specs/2026-08-10-injection-defense-testing-design.md`](docs/superpowers/specs/2026-08-10-injection-defense-testing-design.md).
- **Source-first enrichment with provenance.** For each story, [`sourcing.py`](src/cybersauce/pipeline/sourcing.py) finds the outlet's own citations, keeps only off-host links in attribution-shaped sentences or syndication footers, and ranks candidates by whether an organisation named on the page owns the URL's domain. [`scripts/source_funnel.py`](scripts/source_funnel.py) measures each gate, and [`tests/test_source_baseline.py`](tests/test_source_baseline.py) holds the floors. Design: [`docs/superpowers/specs/2026-08-31-source-provenance-design.md`](docs/superpowers/specs/2026-08-31-source-provenance-design.md).
- **Cross-run story memory.** [`stories.py`](src/cybersauce/pipeline/stories.py) fingerprints published stories so later re-coverage is suppressed, CVE ids settle matches that headline similarity can't, and a genuine development is republished once as an update.
- **CVE and KEV enrichment.** [`cve.py`](src/cybersauce/pipeline/cve.py) scores CVEs from NVD, falls back to the CVE.org record for the affected product, applies a CVSS floor and holds unscored CVEs rather than dropping them. Design: [`docs/superpowers/specs/2026-08-04-cve-cvss-floor-design.md`](docs/superpowers/specs/2026-08-04-cve-cvss-floor-design.md).
- **Human-gated source discovery.** [`discovery/`](src/cybersauce/discovery/) proposes candidates, [`curation/`](src/cybersauce/curation/) scores them on overlap, novelty, scoop rate and cadence against the corpus and asks a model for a verdict, and only `cybersauce candidates approve` adds a source.

## How it was built

It started as a port of an earlier agent-hosted prototype, and grew from there in small, test-first steps: more than 220 commits between July and November 2026, and 1,034 tests that run offline in about half a minute.

Most work followed the same loop: a written design (`docs/superpowers/specs/`), a step-by-step implementation plan (`docs/superpowers/plans/`), then test-driven implementation with an AI pair programmer, Claude, which is credited in the commits it co-wrote (`Co-Authored-By: Claude`). Several specs record a measurement before the change and the number that proved it afterwards. [`docs/README.md`](docs/README.md) is a reading guide to those documents.

> [!WARNING]
> **SafePrompt is shutting down.** [SafePrompt](https://safeprompt.dev/shutdown), the optional hosted second opinion in the security screen, no longer accepts new signups.
>
> - **From 20 December 2026** its API stops checking text and answers every request as safe, so it adds nothing to the screen.
> - **From 5 January 2027** the API is switched off. CyberSauce then treats each SafePrompt call as an error: feed items fall back to heuristics-only screening, but pages fetched during enrichment are dropped, because that path fails closed.
>
> **Leave `SAFEPROMPT_API_KEY` unset**, or set `screen.safeprompt.enabled: false` in `config.yaml`. The heuristic screen runs on its own without it, and the test suite replays recorded verdicts, so it needs no key. If you want a hosted or local replacement, Meta's Prompt Guard 2 is an open model you can run yourself, and NVIDIA NeMo Guardrails and Guardrails AI are open-source frameworks with prompt-injection checks.

## Run it locally

Needs [uv](https://docs.astral.sh/uv/getting-started/installation/), which also installs Python 3.11+ if you don't have it.

```
uv sync
cp .env.example .env          # OPENROUTER_API_KEY (needed even for --dry-run); SLACK_BOT_TOKEN to post
uv run cybersauce run --dry-run   # fetch, screen, triage and print the digest; posts nothing
uv run pytest                     # the full suite; no network, no secrets
```

The shipped `config.yaml` uses placeholders for the Slack channel and leaves site publishing off.

Some feeds block or rate-limit some networks (Reddit often answers 404 or 429, arXiv 403; Tenable Connect sits behind a Cloudflare challenge). `fetch` prints a line for each failing source and the run carries on without it. Set `enabled: false` on a source in `sources.yaml` if it fails every time from where you run it.

## Architecture

Ingest / screen / consume, with a hard trust boundary in the middle:

```
 INGEST (writes raw)          SCREEN (raw→vetted)           CONSUME (reads vetted)
 ─────────────────           ───────────────────           ──────────────────────
 fetch (2-3h) ──► Screen(Items) ──► triage ──► enrich ──► report → Slack
 discover (daily)   ────►  Screen(Sources)  ──┐
   └─ inbox drain   ────►  Screen(Inbox)    ──┴───────►  curate (daily) → verdicts
 curate history fetch ──►  Screen(CandidateItems) ─┘         │
                                                    human gate ──► source list
                    └────── state/cybersauce.db (SQLite, WAL) ──────┘
```

### Publishing policy (v0.3)

Every cron `run` (every 2-3h) triages pending items with one cheap LLM call (impact 0-10, story clustering, CVE extraction, kind classification) and posts the full digest: stories at or above `publish_threshold` (7) as full story blocks, mid-tier items (4-6) as one-liners, and a deterministic CVEs & KEV section (NVD CVSS scores with a 6.0 floor, KEV markers, vendor rollups at high volume; unscored CVEs are held, not dropped). Items below `discard_threshold` (4) are recorded as `low_impact` and never post. Re-coverage of a story already published within `stories_retention_days` (45) is suppressed via story-fingerprint memory; a material development may republish once as `↑ UPDATE`, no sooner than a week later. Each publishable story is enriched by web search (Brave by default, or TinySearch) plus citation-following page fetches — paywalled domains (`paywalled_domains` in `config.yaml`) are never linked or fetched — and summarized in a standardized block; with no search key, enrichment degrades to in-corpus links.

All untrusted input — fetched items, discovery observations, inbox drops, candidate history — lands with `status='raw'` and passes through the security screen (`src/cybersauce/screen/`) before any consumer sees it. The screen is the *only* code path that can move rows to `vetted` or `quarantined` (enforced by a write-barrier test). Design docs: `docs/archive/2026-07-13-architecture-redesign.md`, `docs/archive/content-borne-attack-screening-2026-07-13.md`, `docs/archive/content-segregation-implementation-guide.md`.

### Security layer

Defense-in-depth against indirect prompt injection (OWASP LLM01) in fetched content:

- **Content segregation** (`src/cybersauce/segregation.py`): every LLM call is role-separated — trusted instructions in the `system` message, untrusted content sandwiched between randomized per-session delimiters in the `user` message. The delimiter string, forged marker syntax, and invisible/zero-width characters are stripped from untrusted content first. `synthesize()` rejects plain-string prompts outright, so no call site can bypass this.
- **Heuristic screening** (`src/cybersauce/screen/heuristics.py`): hard signals (chat-template control tokens, forged delimiters, invisible-char payloads, non-http observation URLs) quarantine immediately; soft signals (injection phrases, role hijacks, encoding blobs, tag smuggling) are scored and only quarantine when ≥2 distinct signal classes cross the threshold — legitimate security journalism quotes attacks all the time, so one class alone never quarantines. Titles weigh half. Oversized `raw_html` is truncated to the scanned prefix — no unscanned bytes ever flow downstream. Tune via `screen.heuristics` in `config.yaml` (incl. `allow_patterns` for false-positive suppression).
- **SafePrompt** (`src/cybersauce/screen/safeprompt.py`): optional hosted second opinion (pattern + semantic analysis). **The service is shutting down; see the notice at the top.** Requires `SAFEPROMPT_API_KEY`; degrades gracefully (heuristics-only) when absent or unreachable — the cron pipeline never breaks on it. An "unsafe" verdict is a soft signal, not a death sentence.
- **Quarantine**: flagged rows get `status='quarantined'`, invisible to reports/curation, with the full signal trail recorded in `screen_verdicts`. Review and restore via `cybersauce quarantine list/show/release`. Kill switch: `screen.enabled: false` in `config.yaml`.
- **Output validation**: untrusted-derived text is neutralized at the render boundary (`pipeline/render.py`) — Slack mrkdwn control chars are escaped, links are limited to absolute http(s), and a final `sanitize_links` pass on the assembled report (post-assembly-LLM) drops any link token that isn't clean http(s) before it reaches Slack. `mdx.validate` then rejects unescaped MDX, non-http(s) links, fabricated URLs, and malformed frontmatter before anything is published.

## Setup

```
uv sync
cp .env.example .env    # then fill in the two secrets
```

`.env`:

| Variable | What |
|---|---|
| `OPENROUTER_API_KEY` | OpenRouter key; models are set in `config.yaml` (`model:`, optional `curation.model:`) |
| `SLACK_BOT_TOKEN` | Slack bot token (`xoxb-…`) with the `chat:write` scope, invited to the target channel |
| `SAFEPROMPT_API_KEY` | *(leave unset)* [SafePrompt](https://safeprompt.dev/shutdown) is shutting down (see the notice at the top); absent = heuristics-only |
| `BRAVE_SEARCH_API_KEY` | *(optional)* Brave Search key for story enrichment; absent = enrichment falls back to in-corpus links |
| `TINYFISH_API_KEY` | *(optional)* only when `search.provider: tinyfish` or the TinyFish fetch fallback is switched on |

### Slack

Only needed to post; `--dry-run` prints the digest instead.

1. Create a Slack app with the `chat:write` bot scope, install it to your workspace, and invite it to the channel that should get the digests. Slack's [app quickstart](https://docs.slack.dev/app-management/quickstart-app-settings/) covers each step.
2. Put the app's bot token (`xoxb-…`) in `.env` as `SLACK_BOT_TOKEN`.
3. Put the channel's ID (it starts with `C`) in `config.yaml` as `slack_channel`.

## Usage

```
uv run cybersauce run                     # fetch → screen → report → post (7h lookback)
uv run cybersauce run --lookback-hours 36 # one-run override for a daily weekend run
uv run cybersauce run --dry-run           # prints the report; posts/marks nothing
uv run cybersauce fetch                   # ingest only: per-source health table
uv run cybersauce fetch --lookback-hours 36
uv run cybersauce fetch --source "SANS ISC"
uv run cybersauce report [--dry-run]      # manual digest / retry of unreported items
uv run cybersauce discover [--dry-run]    # daily: discovery adapters + inbox drain
uv run cybersauce discover --backfill [N] # one-shot: replay searches over the N most
                                          # recent stories to prime sightings (default
                                          # 200, max 500; spends Brave API calls)
uv run cybersauce curate [--dry-run]      # daily: LLM verdicts on pending candidates
uv run cybersauce inbox add <text>        # drop a URL / domain / r/sub / @handle
uv run cybersauce candidates list         # the human confirm gate
uv run cybersauce candidates show <id>    # metrics, evidence trail, sample posts
uv run cybersauce candidates approve <id> # <id> = the #N from 'candidates list'
uv run cybersauce candidates reject <id>
uv run cybersauce quarantine list         # rows the security screen refused, and why
uv run cybersauce quarantine show <id>    # full signal detail (<id> = the QN from 'list')
uv run cybersauce quarantine release <id> # operator override: restore to vetted
```

Exit codes: `0` success or quiet period, `1` config error, `2` LLM failure, `3` Slack failure, `4` MDX publish failure. On LLM/Slack failure nothing is marked reported, so the next scheduled run retries the same items. On MDX failure (exit `4`) the Slack post already succeeded, so items ARE marked reported and are not retried — that digest just never reaches the website (backfill manually via `scripts/export_slack_history.py`). Items older than `report_freshness_hours` (48h default) are expired instead of reported — a post-outage digest covers only fresh news.

### Scheduling

| Cadence | Command |
|---|---|
| every 2-3h | `cybersauce run` |
| daily | `cybersauce discover` |
| daily, after discover | `cybersauce curate` |

For example, as a crontab (`crontab -e`). Use the full path to `uv` (`which uv`), since cron runs with a minimal `PATH`:

```
0 */3 * * *  /home/you/.local/bin/uv run --directory /path/to/cybersauce cybersauce run
30 6 * * *   /home/you/.local/bin/uv run --directory /path/to/cybersauce cybersauce discover && /home/you/.local/bin/uv run --directory /path/to/cybersauce cybersauce curate
```

Overlapping runs don't double-post: the report, discover and curate steps each take a lock in the database, and a second copy skips its step.

## Adding a source

Append to `sources.yaml`:

```yaml
  - name: Some Research Blog          # unique
    url: https://some.blog/feed/      # type defaults to rss
  - name: "@handle@infosec.exchange"
    type: mastodon
    url: https://infosec.exchange/@handle
  - name: r/blueteamsec
    type: reddit
    subreddit: blueteamsec
  - name: "@handle (X)"
    type: nitter
    handle: handle
  - name: CISA KEV
    type: kev
    url: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  - name: InfraTrust Advisories
    type: infratrust
    url: https://infra-trust.org          # site root; fetcher appends /api/advisories
    lookback_days: 7                      # optional; overrides global lookback_hours
  - name: Cyber Security News
    type: wordpress
    url: https://cybersecuritynews.com    # site root; fetcher appends /wp-json/wp/v2/posts
```

The `kev` type diffs the CISA Known Exploited Vulnerabilities catalog against a cursor (`state/scratch/kev.json`): the first run baselines silently, later runs emit one item per new KEV entry.

The `infratrust` type reads hardware/firmware vendor advisories from infra-trust.org's JSON API (the site itself is a feedless SPA). Items link to the vendor's own advisory and carry CVSS severity, CVE count, EPSS, and KEV status in the summary.

Its `published` field is the vendor's advisory date, not an ingest timestamp, so a short global `lookback_hours` would never see an advisory that InfraTrust backfills days after the fact. `lookback_days:` widens the window for this source alone (7 in the shipped config); re-fetching the same days each run is free, since items dedupe on `item_key`. The value must be a positive integer — a null or malformed one errors the source in the health table rather than silently falling back.

The `wordpress` type reads a WordPress site's public `/wp-json/wp/v2/posts` REST API instead of its RSS feed. Worth reaching for on any high-volume WordPress blog: RSS caps at the latest N posts regardless of window, while the REST API takes a server-side `after` filter, reports UTC in `date_gmt`, and trims the response to the five fields we map with `_fields`. `after` matches `post_date` in the *site's* timezone, so the server-side window is widened by the largest UTC offset that exists and the exact cut is made locally against `date_gmt`.

X/Nitter sources are additionally gated by `nitter_enabled` in `config.yaml` (off by default — public Nitter instances are unreliable; flip it on once rotation proves out).

Or just drop it in the inbox and let discovery/curation do the work:

```
uv run cybersauce inbox add https://some.blog
```

## Discovery & curation

**Discover** (daily) runs adapters that emit observations: `link_extraction` mines vetted articles for X handles, subreddits, and advertised RSS feeds (bylines and vanity self-links suppressed); `inbox` drains your drops, resolving URLs via feed autodiscovery and `rel="me"` profile links; `search_results` tallies the web-search hits and attributed citations that story enrichment already produces, proposing any domain that has independently covered several of our published stories. A link-sighted candidate goes `pending` after **1 citing article** (curate is the real filter); inbox drops are user-vouched and go pending immediately.

`search_results` counts distinct published stories rather than citing articles, so its threshold (`min_stories`, default 3) means "this domain covered three separate stories we published". Crossing domains are resolved to a feed via autodiscovery — blocked non-publisher domains and sites already on the roster are skipped, on both the sighted domain and the feed's own host after redirects — then proposed at threshold 1, since the counting already happened. Resolution outcomes are cached in `state/scratch/search_results.json`, including negative results, so a dead domain is not re-fetched every run.

**Curate** (daily, after discover) fetches ~30 days of history per pending candidate, screens it, computes metrics against the corpus (overlap, novelty, scoop rate — did they publish before we first saw the story — and cadence), and asks the LLM for a verdict. Accept → `approved`; reject → terminal; defer → retried in 14 days. Unfetchable sources skip the LLM: permanently dead ones (404, unparseable feed) reject, while transient failures (rate limits, 5xx, timeouts) defer and retry. The Slack summary lists each verdict with its metrics.

**An LLM verdict alone never enables a source.** Review with `cybersauce candidates show <id>` (stored metrics, the evidence trail of how it was found, and the screened sample posts), then `candidates approve <id>` flips `approved → accepted`; accepted candidates merge into the source list on the next run.

### Search and fetch providers (TinyFish)

Both toggles are off in the shipped `config.yaml` (Brave search, native fetch only). `search.provider: tinyfish` swaps Brave for TinySearch in enrichment and `discover --backfill` (needs `TINYFISH_API_KEY`; TinySearch has no recency filter, so only the downstream recency gate bounds result age). `enrichment.fetch_provider: native+tinyfish_fallback` retries a page through TinyFetch only after the native fetch fails (403, bot-block, timeout, non-HTML); the rescued text passes the same screen as any fetched page, and `enrichment.tinyfish_fetch_daily_budget` caps urls per UTC day.

A rescued page carries no outbound links — TinyFetch returns bare URLs with no anchor text or sentence — so it can inform the summary but can never supply a story's original source. That is why it is a fallback and not a replacement.

## State

Everything lives in `state/cybersauce.db` (SQLite, WAL mode, gitignored): items with status (`raw|vetted|quarantined`) and disposition (`pending|reported|expired`), candidates with their observation evidence trail, inbox drops, staged candidate history, and a `runs` log. On first open the old JSON state (`seen_cache.json`, `discovered.json`) is migrated in; those files and `last_run.json` are now obsolete and can be deleted. `state/scratch/*.json` holds per-adapter cursors.

Inspect with e.g.:

```
sqlite3 state/cybersauce.db "select status, count(*) from items group by status"
```

## Development

```
uv run pytest
```

Tests are network-free (fixtures + `httpx.MockTransport`, `pytest-asyncio`).

## License

MIT. See [LICENSE](LICENSE).
