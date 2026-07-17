"""Fetch worker: get every enabled source's items into the database as
vetted rows. No LLM, no Slack, no discovery logic.

Ingests raw, then hands this run's new rows to the security screen — the
tail of the ingester and the only path to vetted status. In the hourly `run`
entry the CLI chains the report worker after this returns; the standalone
`fetch` subcommand stops here.
"""
from __future__ import annotations

import asyncio
import sqlite3
from dataclasses import dataclass, field

from cybersauce import fetchers, screen, store
from cybersauce.models import Config, Item, Source


@dataclass
class FetchSummary:
    items: list[Item] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    new_keys: list[str] = field(default_factory=list)
    vetted_keys: list[str] = field(default_factory=list)
    quarantined_keys: list[str] = field(default_factory=list)


async def _fetch(sources: list[Source], config: Config) -> tuple[list[Item], list[str]]:
    async with fetchers.make_client() as client:
        return await fetchers.fetch_all(sources, config, client)


def run(sources: list[Source], config: Config, conn: sqlite3.Connection) -> FetchSummary:
    summary = FetchSummary()
    summary.items, summary.errors = asyncio.run(_fetch(sources, config))
    for item in summary.items:
        summary.counts[item.source] = summary.counts.get(item.source, 0) + 1

    summary.new_keys = store.insert_raw_items(conn, summary.items)
    summary.vetted_keys = screen.screen_items(conn, summary.new_keys, config)
    summary.quarantined_keys = [
        k for k in summary.new_keys if k not in set(summary.vetted_keys)
    ]
    store.prune_items(conn, config.items_retention_days)
    store.record_run(
        conn,
        "fetch",
        {
            "fetched": len(summary.items),
            "new": len(summary.new_keys),
            "quarantined": len(summary.quarantined_keys),
            "counts": summary.counts,
            "errors": summary.errors,
        },
    )
    return summary


def health_table(
    sources: list[Source],
    config: Config,
    summary: FetchSummary,
    noise_rates: dict[str, tuple[int, int]] | None = None,
) -> str:
    """Per-source status lines, the `fetch` subcommand's stdout."""
    failed = {e.split(":", 1)[0] for e in summary.errors}
    lines = []
    for source in sources:
        if not source.enabled or (source.type == "nitter" and not config.nitter_enabled):
            status = "skipped (disabled)"
        elif source.name in failed:
            status = "ERROR"
        else:
            status = f"{summary.counts.get(source.name, 0)} items"
        if noise_rates and source.name in noise_rates:
            total, noise = noise_rates[source.name]
            warn_rate = float(config.triage.get("noise_warn_rate", 0.3))
            warn_min = int(config.triage.get("noise_warn_min_items", 10))
            if total >= warn_min and total and noise / total >= warn_rate:
                status += f"   NOISY ({noise}/{total} = {noise * 100 // total}% off-topic, 7d)"
        lines.append(f"{source.name:45s} {status}")
    for error in summary.errors:
        lines.append(f"  ! {error}")
    lines.append(
        f"\n{len(summary.items)} items from {len(summary.counts)} sources,"
        f" {len(summary.errors)} errors ({len(summary.new_keys)} new,"
        f" {len(summary.quarantined_keys)} quarantined)"
    )
    if summary.quarantined_keys:
        for key in summary.quarantined_keys:
            lines.append(f"  Q {key}")
        lines.append("  review with: cybersauce quarantine list")
    return "\n".join(lines)
