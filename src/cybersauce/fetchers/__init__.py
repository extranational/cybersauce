"""Fetcher plugin registry. Each fetcher: (Source, Config) -> list[Item]."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from cybersauce.models import Config, Item, Source

FETCHERS: dict[str, Callable[[Source, Config], list[Item]]] = {}

# Honest bot UA. The Manus version spoofed a browser UA and got empty
# responses from Check Point, CyberScoop, Avast, Google properties, Rapid7.
UA = "cybersauce/0.1 (+rss digest bot)"


def fetcher(type_: str):
    def register(fn: Callable[[Source, Config], list[Item]]):
        FETCHERS[type_] = fn
        return fn

    return register


def fetch_all(sources: list[Source], config: Config) -> tuple[list[Item], list[str]]:
    """Fetch every enabled source in parallel; per-source failures become errors."""
    active = [
        s
        for s in sources
        if s.enabled and not (s.type == "nitter" and not config.nitter_enabled)
    ]
    items: list[Item] = []
    errors: list[str] = []

    def run(source: Source) -> list[Item]:
        return FETCHERS[source.type](source, config)

    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = {pool.submit(run, s): s for s in active}
        for fut in as_completed(futures):
            source = futures[fut]
            try:
                items.extend(fut.result())
            except Exception as e:
                errors.append(f"{source.name}: {e}")
    return items, errors


# Import for side effect: each module registers itself in FETCHERS.
from cybersauce.fetchers import mastodon, nitter, reddit, rss, tenable_connect  # noqa: E402,F401
