"""Discovery adapter framework.

Adapters observe potential new sources and emit Observations; they never
write vetted state, never edit the source list, never post. The discover
worker runs the enabled adapters concurrently, lands their output raw, and
hands it to the security screen. graph_crawl and endorsements drop in here
later by registering under new names (add them to config.KNOWN_ADAPTERS).
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from typing import Awaitable, Callable

import httpx

from cybersauce.models import Config, Observation, Source
from cybersauce.pipeline import sourcing


@dataclass
class DiscoveryContext:
    config: Config
    sources: list[Source]
    conn: sqlite3.Connection
    client: httpx.AsyncClient
    # Per-adapter scratch state (e.g. link_extraction's cursor), persisted to
    # state/scratch/<adapter>.json by the worker after a successful run.
    scratch: dict = field(default_factory=dict)
    dry_run: bool = False


Adapter = Callable[[DiscoveryContext], Awaitable[list[Observation]]]
ADAPTERS: dict[str, Adapter] = {}


def adapter(name: str):
    def register(fn: Adapter):
        ADAPTERS[name] = fn
        return fn

    return register


def known_source_urls(sources: list[Source]) -> set[str]:
    """Canonical URLs of already-configured sources — never re-proposed.
    Normalized: lowercase, no trailing slash."""
    urls = {s.url.rstrip("/").lower() for s in sources if s.url}
    urls |= {
        f"https://x.com/{s.extra['handle']}".lower()
        for s in sources
        if s.type == "nitter" and s.extra.get("handle")
    }
    urls |= {
        f"https://www.reddit.com/r/{s.extra['subreddit']}".lower()
        for s in sources
        if s.type == "reddit" and s.extra.get("subreddit")
    }
    return urls


def known_source_domains(sources: list[Source]) -> set[str]:
    """Registrable domains already represented in the source list.

    Uses every source, not just enabled ones: a disabled source is a decision
    already made, and re-proposing it is noise.
    """
    return {sourcing.registrable(s.url) for s in sources if s.url} - {""}


# Import for side effect: each module registers itself in ADAPTERS.
from cybersauce.discovery import inbox, link_extraction, search_results  # noqa: E402,F401
