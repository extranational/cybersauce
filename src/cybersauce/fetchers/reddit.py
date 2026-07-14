"""Reddit fetcher: subreddits expose RSS at /r/{sub}/.rss.

Reddit 429s parallel unauthenticated requests readily. fetch_all's per-host
lock already serializes reddit sources; this fetcher adds spacing between
requests and one generous-backoff retry.
"""
from __future__ import annotations

import asyncio

import httpx

from cybersauce import fetchers
from cybersauce.fetchers import rss
from cybersauce.models import Config, Item, Source

SPACING = 2
RETRY_DELAY = 10


@fetchers.fetcher("reddit")
async def fetch(source: Source, config: Config, client: httpx.AsyncClient) -> list[Item]:
    sub = source.extra.get("subreddit")
    if not sub:
        raise ValueError("reddit source needs a 'subreddit' key")
    url = f"https://www.reddit.com/r/{sub}/.rss"
    try:
        return await rss.fetch_url(url, source.name, config, client)
    except httpx.HTTPStatusError as e:
        if e.response.status_code != 429:
            raise
        await asyncio.sleep(RETRY_DELAY)
        return await rss.fetch_url(url, source.name, config, client)
    finally:
        # Still inside the per-host lock: space out the next reddit request.
        await asyncio.sleep(SPACING)
