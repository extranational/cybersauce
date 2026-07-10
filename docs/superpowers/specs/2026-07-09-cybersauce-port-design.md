# CyberSauce Intel — Port from Manus to Standalone Python Project

**Date:** 2026-07-09
**Status:** Approved

## Purpose

Port the CyberSauce Intel pipeline (hourly cybersecurity news digest posted to Slack) out of Manus into a self-contained, uv-managed Python project at `<repo root>`. It runs locally first, then as a scheduled command under the Hermes agent (NousResearch/Hermes-agent), which invokes it cron-style: one CLI command per run, run-once-and-exit.

Source material: the Manus task export in `site/docs/cyber-intel/` (reviewed and live-tested 2026-07-09). The fetch→dedupe→synthesize→post architecture and seen-cache design are proven and carried over; everything Manus- or Ubuntu-specific is replaced.

## Decisions (settled during brainstorming)

| Topic | Decision |
| --- | --- |
| Structure | Small plugin package (approach B): fetcher module per source type, four pipeline stages, JSON state files. No DB, no UI. |
| Social sources | Actually fetched as feed items (today they are prompt decoration only). Mastodon via built-in RSS, Reddit via subreddit RSS. |
| X/Twitter | Best-effort via Nitter RSS mirrors, rotating through a configurable instance list; when all fail, the run proceeds without X items and the report footer notes it. |
| LLM | OpenRouter (OpenAI-compatible endpoint via `openai` SDK + `base_url`); model name is config, not code. |
| Slack | Bot token, `chat.postMessage` to #digests (`C0123456789`), chunked if >4,000 chars. |
| Auto-discovery | Heuristic prefilter + LLM vetting piggybacked on the synthesis call (no extra API calls). Approved candidates auto-activate; report footer notes additions so the user can prune. |
| Scope | Technical intel only — the 47 curated feeds. No M&A/business/product-launch sections. |
| Prompt | Cleaned up (feed-count mismatch, timezone, dead sections removed) and externalized to `prompts/report.md`; deeper redesign deferred until real output is observed. |

## Layout

```
cybersauce/
├── pyproject.toml            # uv-managed; [project.scripts] cybersauce = "cybersauce.cli:main"
├── config.yaml               # slack channel, openrouter model, lookback hours, nitter instances, report options
├── sources.yaml              # all sources; each: name, type, url/handle, enabled, tags
├── prompts/report.md         # synthesis prompt template with {placeholders}
├── .env.example              # OPENROUTER_API_KEY, SLACK_BOT_TOKEN
├── state/                    # gitignored: seen_items.json, discovered.json, last_run.json
└── src/cybersauce/
    ├── cli.py                # subcommands: run / fetch-only / dry-run
    ├── config.py             # load + validate config.yaml, sources.yaml, env
    ├── models.py             # Item, Source, Candidate dataclasses
    ├── fetchers/
    │   ├── __init__.py       # FETCHERS registry: type name → fetch function
    │   ├── rss.py            # httpx, follow redirects, sane UA
    │   ├── mastodon.py       # derives https://<instance>/@<user>.rss, delegates to rss
    │   ├── reddit.py         # https://www.reddit.com/r/<sub>/.rss, delegates to rss
    │   ├── nitter.py         # rotates instances from config; best-effort
    │   └── tenable_connect.py# ported __NEXT_DATA__ token + Khoros LiQL API scraper
    ├── pipeline/
    │   ├── dedupe.py         # seen-cache: normalized-URL key, title-hash fallback, 14-day expiry
    │   ├── discovery.py      # candidate extraction, heuristic prefilter, applies LLM verdicts
    │   ├── synthesize.py     # renders prompt template, calls OpenRouter, parses verdict JSON block
    │   └── slack.py          # chat.postMessage with chunking
    └── report_context.py     # assembles template variables; timezone via zoneinfo America/Los_Angeles
```

## Flow per run

1. **Load config** — `config.yaml`, `sources.yaml`, `state/discovered.json` (auto-discovered sources merge with configured ones), env vars. Validation errors exit nonzero with a clear message.
2. **Fetch** — all enabled sources in a thread pool. Per-source failures are collected as errors, never fatal. Lookback window from config (default 6h). Each fetcher returns `list[Item]`.
3. **Dedupe** — filter against `state/seen_items.json`. Key: normalized URL (strip fragment, trailing slash, utm/ref params), falling back to SHA1 of lowercased title. Entries expire after 14 days. If zero new items, exit 0 without posting (quiet period).
4. **Discover** — extract candidate sources from item HTML: social account links and `<link rel=alternate>` RSS feeds. Heuristic prefilter: drop handles matching known byline/vanity patterns, require a candidate be seen in ≥2 distinct articles (sightings tracked in `state/discovered.json`) before proposing it for vetting.
5. **Synthesize** — render `prompts/report.md` with items, source stats, errors, and pending candidates; one OpenRouter chat call returns the Slack-mrkdwn report plus a trailing fenced JSON block with per-candidate verdicts (`accept`/`reject` + one-line reason). `NO_RELEVANT_ITEMS` sentinel suppresses posting (items still marked seen).
6. **Post** — Slack `chat.postMessage`; messages over ~4,000 chars split on section boundaries.
7. **Persist** — only after a successful post (or suppressed post): update seen-cache; append accepted candidates to `state/discovered.json` as enabled sources (fetched from next run); record `state/last_run.json`.

## Error handling

- Single-source fetch failure: logged, counted, summarized in the report footer ("N sources unreachable"). Never fatal.
- All Nitter instances down: X items absent this run, footer notes it, everything else proceeds.
- LLM call or Slack post failure: exit nonzero with the error on stderr (visible to Hermes). Seen-cache is NOT updated, so the next run retries the same items — the post-then-persist ordering from the Manus version is preserved.
- Malformed verdict JSON from the LLM: report still posts; candidates simply stay pending for the next run.

## Portability requirements

Developed and run on Windows first, then Hermes (assume POSIX there). Therefore: no `%-d`/`%-I` strftime (use manual formatting), UTF-8 output forced (`PYTHONUTF8` or explicit stream config), `pathlib` relative to the project root for all state/config paths, timezone via `zoneinfo("America/Los_Angeles")` — never a fixed UTC offset. Secrets only from environment (`.env` supported for local dev via python-dotenv).

## What's fixed relative to the Manus version

- Feeds fetched with redirect-following and a UA that isn't bot-blocked (fixes ~8 dead feeds: Check Point, CyberScoop, Avast, Google properties, Rapid7-class failures).
- Social sources are real fetched sources; the curated seed accounts (16 X + 15 Mastodon from the old registry) move into `sources.yaml` as actual entries instead of a registry file that was never seeded in practice.
- Auto-discovery no longer harvests author vanity links into the source list unvetted.
- Dead orchestrator (`cyber_monitor.py`'s 450 lines of unused library code) is not ported.
- Prompt no longer claims 97 feeds while fetching 47; count is computed.

## Dependencies

`httpx`, `feedparser`, `beautifulsoup4`, `pyyaml`, `openai` (as OpenRouter client), `slack-sdk`, `python-dotenv`. Python ≥3.11 (zoneinfo, tomllib headroom). Dev: `pytest`.

## Testing

- Unit tests (no network): dedupe key normalization and expiry; discovery prefilter (byline junk rejected, ≥2-sighting threshold); config validation failures; each fetcher parsing fixture payloads (real captured RSS/HTML/JSON responses committed as fixtures).
- Verdict-JSON parsing including malformed output.
- End-to-end check: `cybersauce run --dry-run` executes the full pipeline with real fetches but prints the report to stdout instead of posting and does not persist state.

## Out of scope

Business/M&A source tier (sources.yaml carries a `tags` field so it can be added by config later), paid X API, web UI, SQLite, async rewrite, deep prompt redesign, Hermes-side schedule configuration (we deliver the command; Hermes owns the trigger).
