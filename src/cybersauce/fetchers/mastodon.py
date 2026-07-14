"""Mastodon fetcher: every profile exposes RSS at {profile_url}.rss."""
from __future__ import annotations

import httpx

from cybersauce import fetchers
from cybersauce.fetchers import rss
from cybersauce.models import Config, Item, Source


@fetchers.fetcher("mastodon")
async def fetch(source: Source, config: Config, client: httpx.AsyncClient) -> list[Item]:
    url = source.url.rstrip("/") + ".rss"
    return await rss.fetch_url(url, source.name, config, client)
