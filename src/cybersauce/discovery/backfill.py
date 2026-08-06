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

# The live path uses 'pw' (past week). Replaying stories older than that under
# the same filter would return nothing — this is the whole reason backfill
# cannot simply call the live code path.
BACKFILL_FRESHNESS = "pm"


def _client() -> httpx.Client:
    return httpx.Client(follow_redirects=True)


def run(
    conn: sqlite3.Connection, config: Config, limit: int, sleep=time.sleep
) -> int:
    """Replay searches for the `limit` most recent stories. Returns the count
    processed. Idempotent: sightings insert-or-ignore per (story, url)."""
    rows = store.recent_stories(conn, limit)
    processed = 0
    with _client() as client:
        for row in rows:
            query = row["headline"].replace("-", " ")
            cve_ids = json.loads(row["cve_ids"] or "[]")
            if cve_ids:
                query += " " + " ".join(cve_ids)
            results = websearch.strip_paywalled(
                websearch.search(query, client, freshness=BACKFILL_FRESHNESS),
                config.paywalled_domains,
            )
            store.record_sightings(
                conn, row["fingerprint"], [(r.url, "result") for r in results]
            )
            processed += 1
            print(f"  {row['fingerprint']}: {len(results)} result(s)")
            sleep(SLEEP_SECONDS)
    return processed
