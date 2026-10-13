"""One-shot backfill: replay searches over already-published stories.

The live enrichment path discards its search results, so a fresh install has
no sightings and the search_results adapter has nothing to tally. This primes
it from the stories table. Not part of any cron — run once by hand.
"""
from __future__ import annotations

import json
import sqlite3
import time

import httpx

from cybersauce import store
from cybersauce.models import Config
from cybersauce.pipeline import websearch

# Brave's free tier is roughly one query per second.
SLEEP_SECONDS = 1.0

# Past month. The live path used to be 'pw' and this constant existed to widen
# past it; since 2026-08-31 the live default is 'pm' too and the two have
# converged. The knob stays separate because the populations are: backfill
# replays stories after the fact and may need to widen further, which must not
# drag the live path's coverage selection out with it.
BACKFILL_FRESHNESS = "pm"

# SQLite treats `LIMIT -1` as "no limit," and argparse happily accepts a
# negative int, so an unclamped typo (or an unbounded value) could replay the
# entire stories table — hundreds of paid Brave queries. Clamp regardless of
# sign or magnitude.
MAX_BACKFILL = 500


def _client() -> httpx.Client:
    return httpx.Client(follow_redirects=True)


def _query_for(row) -> str:
    """Reconstruct the live enrichment query for one story."""
    query = row["headline"].replace("-", " ")
    cve_ids = json.loads(row["cve_ids"] or "[]")
    if cve_ids:
        query += " " + " ".join(cve_ids)
    return query


def run(
    conn: sqlite3.Connection,
    config: Config,
    limit: int,
    dry_run: bool = False,
    sleep=time.sleep,
) -> int:
    """Replay searches for the `limit` most recent stories. Returns the count
    processed. Idempotent: sightings insert-or-ignore per (story, url).

    A dry run issues no network calls (searches cost money) and persists
    nothing — it prints the query it would issue for each story.
    """
    clamped = max(0, min(limit, MAX_BACKFILL))
    if clamped != limit:
        print(f"backfill: limit {limit} clamped to {clamped} (cap {MAX_BACKFILL})")
    limit = clamped

    rows = store.recent_stories(conn, limit)
    processed = 0

    if dry_run:
        for row in rows:
            print(f"  [dry run] {row['fingerprint']}: would search {_query_for(row)!r}")
            processed += 1
        return processed

    with _client() as client:
        for row in rows:
            results = websearch.strip_paywalled(
                websearch.search(_query_for(row), client,
                                 freshness=BACKFILL_FRESHNESS, config=config),
                config.paywalled_domains,
            )
            store.record_sightings(
                conn, row["fingerprint"], [(r.url, "result") for r in results]
            )
            processed += 1
            print(f"  {row['fingerprint']}: {len(results)} result(s)")
            sleep(SLEEP_SECONDS)
    return processed
