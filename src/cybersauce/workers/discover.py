"""Discover worker: run the enabled discovery adapters, screen their
observations, and merge them into the candidate table. Never edits the
source list, never posts.
"""
from __future__ import annotations

import asyncio
import sqlite3

from cybersauce import fetchers, runlock, screen, store
from cybersauce.discovery import ADAPTERS, DiscoveryContext, known_source_urls
from cybersauce.models import Config, Observation, Source
from cybersauce.state import load_json, save_json, state_path

EXIT_OK = 0


def _scratch_path(config: Config, name: str):
    return state_path(config.root, f"scratch/{name}.json")


async def _run_adapters(
    sources: list[Source], config: Config, conn: sqlite3.Connection, dry_run: bool
) -> tuple[dict[str, list[Observation]], dict[str, DiscoveryContext], list[str]]:
    results: dict[str, list[Observation]] = {}
    contexts: dict[str, DiscoveryContext] = {}
    errors: list[str] = []
    enabled = [
        name
        for name, block in config.discovery.items()
        if block.get("enabled", True) and name in ADAPTERS
    ]
    async with fetchers.make_client() as client:
        async def run_one(name: str) -> None:
            ctx = DiscoveryContext(
                config=config,
                sources=sources,
                conn=conn,
                client=client,
                scratch=load_json(_scratch_path(config, name), {}),
                dry_run=dry_run,
            )
            contexts[name] = ctx
            try:
                results[name] = await ADAPTERS[name](ctx)
            except Exception as e:
                errors.append(f"{name}: {e}")
                results[name] = []

        await asyncio.gather(*(run_one(n) for n in enabled))
    return results, contexts, errors


def run(
    sources: list[Source],
    config: Config,
    conn: sqlite3.Connection,
    dry_run: bool = False,
    backfill: int | None = None,
) -> int:
    if backfill is not None:
        from cybersauce.discovery import backfill as backfill_mod

        count = backfill_mod.run(conn, config, backfill, dry_run=dry_run)
        if dry_run:
            print(f"dry run: would backfill {count} story/stories; nothing persisted")
        else:
            print(f"backfilled {count} story/stories")
        return EXIT_OK
    if not runlock.acquire(conn, "discover"):
        print("another discover run in progress; exiting")
        return EXIT_OK
    try:
        return _run_locked(sources, config, conn, dry_run)
    finally:
        runlock.release(conn, "discover")


def _run_locked(
    sources: list[Source],
    config: Config,
    conn: sqlite3.Connection,
    dry_run: bool = False,
) -> int:
    results, contexts, errors = asyncio.run(
        _run_adapters(sources, config, conn, dry_run)
    )
    observations = [ob for obs in results.values() for ob in obs]

    for name, obs in sorted(results.items()):
        print(f"{name}: {len(obs)} observation(s)")
    for error in errors:
        print(f"  ! adapter failed: {error}")

    if dry_run:
        for ob in observations:
            print(f"  [{ob.kind}] {ob.handle} ({ob.url}) — {ob.evidence}")
        print("dry run: nothing persisted")
        return EXIT_OK

    # Ingest raw -> screen (Screen(Sources)/Screen(Inbox); never chains report)
    ids = store.insert_raw_observations(conn, observations)
    screen.screen_observations(conn, ids, config)

    touched = store.merge_vetted_observations(conn, known_source_urls(sources))
    thresholds = {
        "link": int(config.discovery.get("link_extraction", {}).get("min_sightings", 1)),
        "inbox": 1,   # user-vouched: promote immediately
        "search": 1,  # the adapter already applied min_stories
    }
    promoted = store.promote_candidates(conn, thresholds)
    for cand in promoted:
        print(f"candidate pending: [{cand['kind']}] {cand['handle']} ({cand['url']})")

    for name, ctx in contexts.items():
        if ctx.scratch:
            save_json(_scratch_path(config, name), ctx.scratch)

    store.record_run(
        conn,
        "discover",
        {
            "observations": {name: len(obs) for name, obs in results.items()},
            "candidates_touched": len(touched),
            "promoted": len(promoted),
            "errors": errors,
        },
    )
    print(
        f"{len(observations)} observation(s), {len(touched)} candidate(s) touched,"
        f" {len(promoted)} promoted to pending"
    )
    return EXIT_OK
