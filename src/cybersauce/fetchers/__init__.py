"""Async fetcher plugin registry.

Each fetcher: async (Source, Config, httpx.AsyncClient) -> list[Item].
fetch_all runs them concurrently under a global semaphore plus per-host
locks (hosts like reddit.com and shared Mastodon instances 429 parallel
unauthenticated requests — serialize per host, parallelize across hosts).
"""
from __future__ import annotations

import asyncio
from typing import Awaitable, Callable
from urllib.parse import urlparse

import httpx

from cybersauce.models import Config, Item, Source

Fetcher = Callable[[Source, Config, httpx.AsyncClient], Awaitable[list[Item]]]
FETCHERS: dict[str, Fetcher] = {}

# Honest bot UA. The Manus version spoofed a browser UA and got empty
# responses from Check Point, CyberScoop, Avast, Google properties, Rapid7.
UA = "cybersauce/0.1 (+rss digest bot)"

MAX_CONCURRENCY = 16


def fetcher(type_: str):
    def register(fn: Fetcher):
        FETCHERS[type_] = fn
        return fn

    return register


def make_client() -> httpx.AsyncClient:
    """The house client: HTTP/2, redirects, honest UA."""
    return httpx.AsyncClient(
        http2=True,
        follow_redirects=True,
        headers={"User-Agent": UA},
        timeout=10,
    )


def _host_key(source: Source, config: Config) -> str:
    """Serialization group for a source. Sources on the same host share a
    lock so we never hammer one server in parallel."""
    if source.type == "reddit":
        return "www.reddit.com"
    if source.type == "nitter":
        return "nitter"  # rotation walks shared instances; serialize as one
    host = urlparse(source.url).netloc.lower()
    return host or source.name


def active_sources(sources: list[Source], config: Config) -> list[Source]:
    return [
        s
        for s in sources
        if s.enabled and not (s.type == "nitter" and not config.nitter_enabled)
    ]


async def fetch_all(
    sources: list[Source], config: Config, client: httpx.AsyncClient
) -> tuple[list[Item], list[str]]:
    """Fetch every enabled source concurrently; per-source failures become
    errors, never exceptions."""
    active = active_sources(sources, config)
    semaphore = asyncio.Semaphore(MAX_CONCURRENCY)
    host_locks: dict[str, asyncio.Lock] = {}
    items: list[Item] = []
    errors: list[str] = []

    async def run(source: Source) -> None:
        lock = host_locks.setdefault(_host_key(source, config), asyncio.Lock())
        async with semaphore, lock:
            try:
                items.extend(await FETCHERS[source.type](source, config, client))
            except Exception as e:
                # Timeouts stringify to "", so fall back to the exception type.
                errors.append(f"{source.name}: {str(e) or type(e).__name__}")

    await asyncio.gather(*(run(s) for s in active))
    return items, errors


# Import for side effect: each module registers itself in FETCHERS.
from cybersauce.fetchers import (  # noqa: E402,F401
    infratrust,
    kev,
    mastodon,
    nitter,
    reddit,
    rss,
    tenable_connect,
    wordpress,
)
