"""search_results adapter: propose sources from domains that independently
covered stories we published.

Enrichment already queries the web per publishable story and harvests
attributed citations from the pages it fetches; report records both as
sightings. This adapter tallies them by registrable domain and proposes any
domain seen across `min_stories` distinct published stories, resolving it to a
feed before emitting an Observation.

Counting happens here rather than in promote_candidates, so this provenance
promotes at threshold 1 — the pattern inbox already uses.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
from bs4 import BeautifulSoup

from cybersauce import store
from cybersauce.discovery import DiscoveryContext, adapter, known_source_domains
from cybersauce.discovery.feeds import feed_links
from cybersauce.models import Observation

DEFAULT_MIN_STORIES = 3
DEFAULT_RETRY_HOURS = 24

# Domains where "follow this domain's feed" is impossible or meaningless.
# A blocklist of non-publishers, not an allowlist of approved outlets —
# sourcing.py documents why domain tiering was rejected. General-news outlets
# are deliberately absent: prompts/curate.md already rejects them on the merits.
DEFAULT_BLOCKED = [
    "first.org", "cve.org", "mitre.org", "nist.gov",
    "github.com", "gitlab.com", "huggingface.co",
    "medium.com", "web.archive.org", "archive.ph", "wikipedia.org",
    "youtube.com", "youtu.be", "redd.it", "x.com",
]


async def resolve_feed(
    domain: str, client: httpx.AsyncClient
) -> tuple[str | None, bool]:
    """Resolve a domain to its advertised feed.

    Returns (feed_url, permanent). `permanent` False means the failure was
    plausibly transient and the domain should be retried later; True means
    never retry. Mirrors curate._fetch_failure_verdict's split.
    """
    try:
        resp = await client.get(f"https://{domain}", timeout=10)
        resp.raise_for_status()
    except httpx.HTTPStatusError as e:
        code = e.response.status_code
        return None, (400 <= code < 500 and code != 429)
    except Exception:
        return None, False  # timeout, DNS, connection reset — try again later
    feeds = feed_links(BeautifulSoup(resp.text, "html.parser"), str(resp.url))
    if not feeds:
        return None, True  # fetched fine, simply advertises no feed
    return feeds[0], True


def _should_skip(entry: dict, now: datetime) -> bool:
    """True when a cached resolution means we must not fetch again now."""
    if entry.get("feed"):
        return True  # already resolved and proposed
    retry_after = entry.get("retry_after")
    if not retry_after:
        return True  # permanently dead
    return now < datetime.fromisoformat(retry_after)


@adapter("search_results")
async def run(ctx: DiscoveryContext) -> list[Observation]:
    block = ctx.config.discovery.get("search_results", {})
    min_stories = int(block.get("min_stories", DEFAULT_MIN_STORIES))
    retry_hours = int(block.get("resolve_retry_hours", DEFAULT_RETRY_HOURS))
    blocked = {d.lower() for d in block.get("blocked_domains", DEFAULT_BLOCKED)}
    known = known_source_domains(ctx.sources)
    resolved: dict = ctx.scratch.get("resolved", {})
    now = datetime.now(timezone.utc)

    observations: list[Observation] = []
    for row in store.domain_sighting_counts(ctx.conn, min_stories):
        domain = row["domain"]
        if domain in blocked or domain in known:
            continue
        entry = resolved.get(domain)
        if entry is not None and _should_skip(entry, now):
            continue

        feed, permanent = await resolve_feed(domain, ctx.client)
        record: dict = {"feed": feed}
        if feed is None and not permanent:
            record["retry_after"] = (now + timedelta(hours=retry_hours)).isoformat()
        if not ctx.dry_run:
            ctx.scratch.setdefault("resolved", {})[domain] = record
        if feed is None:
            continue

        observations.append(
            Observation(
                kind="rss",
                handle=domain,
                url=feed,
                provenance="search",
                evidence=(
                    f'covered {row["stories"]} of our stories'
                    f' (e.g. "{row["sample_fingerprint"]}")'
                ),
            )
        )
    return observations
