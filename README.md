# CyberSauce

Hourly cybersecurity intel digest. Fetches ~80 sources (RSS, Mastodon, Reddit, X-via-Nitter, Tenable Connect), dedupes against a 14-day seen-cache, synthesizes a Slack report with an LLM (OpenRouter), auto-discovers new sources from article links, and posts to `#digests`. Runs once and exits — designed to be cron-driven.

Ported from a Manus agent pipeline; the original export lives in `reference/manus-export/` for archaeology only.

## Setup

```
uv sync
cp .env.example .env    # then fill in the two secrets
```

`.env`:

| Variable | What |
|---|---|
| `OPENROUTER_API_KEY` | OpenRouter key; model is set in `config.yaml` (`model:`) |
| `SLACK_BOT_TOKEN` | Slack bot token (`xoxb-…`) with the `chat:write` scope, invited to the target channel |

## Usage

```
uv run cybersauce fetch                 # feed health check: item count per source
uv run cybersauce fetch --source "SANS ISC"
uv run cybersauce run --dry-run         # full pipeline, prints report, persists nothing
uv run cybersauce run                   # fetch → dedupe → discover → synthesize → post
```

Exit codes: `0` success or quiet period, `1` config error, `2` LLM failure, `3` Slack failure. On LLM/Slack failure the seen-cache is **not** updated, so the next run retries the same items.

### Hermes / cron

Schedule this hourly:

```
uv run --directory <repo root> cybersauce run
```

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

## Auto-discovery

Article bodies are scanned for X handles, subreddits, and RSS feed links. A candidate sighted in **2+ distinct articles** (with byline and vanity self-links suppressed) is proposed to the LLM inside the regular synthesis call; accepted candidates are written to `state/discovered.json` and merged into the source list on subsequent runs. Rejected candidates are never re-proposed. To overrule a verdict, edit its `status` in `state/discovered.json`.

## State (`state/`, gitignored)

| File | Purpose |
|---|---|
| `seen_cache.json` | dedup keys, 14-day expiry; updated only after a successful post |
| `discovered.json` | discovery candidates and verdicts |
| `last_run.json` | timestamp/counts/errors of the last run |

## Development

```
uv run pytest
```

Tests are network-free (fixtures + `httpx.MockTransport`). Known caveat: Tenable Connect sits behind a Cloudflare challenge on some networks; if `fetch` shows it erroring persistently, set `enabled: false` on it in `sources.yaml`.
