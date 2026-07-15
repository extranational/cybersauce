# CyberSauce

Self-tuning cybersecurity intel engine. Fetches ~80 sources (RSS, Mastodon, Reddit, X-via-Nitter, Tenable Connect), synthesizes an hourly Slack digest with an LLM (OpenRouter), discovers candidate sources from article links and inbox drops, curates them with per-candidate LLM verdicts — and never enables a source without a human confirming. Run-once-and-exit subcommands, designed to be cron-driven.

Ported from a Manus agent pipeline; the original export lives in `reference/manus-export/` for archaeology only.

## Architecture

Ingest / screen / consume, with a hard trust boundary in the middle:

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

All untrusted input — fetched items, discovery observations, inbox drops, candidate history — lands with `status='raw'` and passes through the security screen (`src/cybersauce/screen/`) before any consumer sees it. The screen is currently a promote-everything stub, but it is the *only* code path that can move rows to `vetted`; replacing the stub touches nothing else. Design doc: `docs/plans/2026-07-13-architecture-redesign.md`.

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

## Usage

```
uv run cybersauce run                     # hourly: fetch → screen → report → post
uv run cybersauce run --dry-run           # prints the report; posts/marks nothing
uv run cybersauce fetch                   # ingest only: per-source health table
uv run cybersauce fetch --source "SANS ISC"
uv run cybersauce report [--dry-run]      # manual digest / retry of unreported items
uv run cybersauce discover [--dry-run]    # daily: discovery adapters + inbox drain
uv run cybersauce curate [--dry-run]      # daily: LLM verdicts on pending candidates
uv run cybersauce inbox add <text>        # drop a URL / domain / r/sub / @handle
uv run cybersauce candidates list         # the human confirm gate
uv run cybersauce candidates show <id>    # metrics, evidence trail, sample posts
uv run cybersauce candidates approve <id> # <id> = the #N from 'candidates list'
uv run cybersauce candidates reject <id>
```

Exit codes: `0` success or quiet period, `1` config error, `2` LLM failure, `3` Slack failure, `4` MDX publish failure. On LLM/Slack failure nothing is marked reported, so the next hourly run retries the same items. On MDX failure (exit `4`) the Slack post already succeeded, so items ARE marked reported and are not retried — that digest just never reaches the website (backfill manually via `scripts/export_slack_history.py`). Items older than `report_freshness_hours` (48h default) are expired instead of reported — a post-outage digest covers only fresh news.

### Hermes / cron

| Cadence | Command |
|---|---|
| hourly | `uv run --directory <repo root> cybersauce run` |
| daily | `uv run --directory <repo root> cybersauce discover` |
| daily, after discover | `uv run --directory <repo root> cybersauce curate` |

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
```

X/Nitter sources are additionally gated by `nitter_enabled` in `config.yaml` (off by default — public Nitter instances are unreliable; flip it on once rotation proves out).

Or just drop it in the inbox and let discovery/curation do the work:

```
uv run cybersauce inbox add https://some.blog
```

## Discovery & curation

**Discover** (daily) runs adapters that emit observations: `link_extraction` mines vetted articles for X handles, subreddits, and advertised RSS feeds (bylines and vanity self-links suppressed); `inbox` drains your drops, resolving URLs via feed autodiscovery and `rel="me"` profile links. A link-sighted candidate goes `pending` after **2 distinct citing articles**; inbox drops are user-vouched and go pending immediately.

**Curate** (daily, after discover) fetches ~30 days of history per pending candidate, screens it, computes metrics against the corpus (overlap, novelty, scoop rate — did they publish before we first saw the story — and cadence), and asks the LLM for a verdict. Accept → `approved`; reject → terminal; defer → retried in 14 days. Unfetchable sources skip the LLM: permanently dead ones (404, unparseable feed) reject, while transient failures (rate limits, 5xx, timeouts) defer and retry. The Slack summary lists each verdict with its metrics.

**An LLM verdict alone never enables a source.** Review with `cybersauce candidates show <id>` (stored metrics, the evidence trail of how it was found, and the screened sample posts), then `candidates approve <id>` flips `approved → accepted`; accepted candidates merge into the source list on the next run.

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

Tests are network-free (fixtures + `httpx.MockTransport`, `pytest-asyncio`). Known caveat: Tenable Connect sits behind a Cloudflare challenge on some networks; if `fetch` shows it erroring persistently, set `enabled: false` on it in `sources.yaml`.
