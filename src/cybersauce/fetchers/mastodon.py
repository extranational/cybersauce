"""Mastodon fetcher: every profile exposes RSS at {profile_url}.rss."""
from __future__ import annotations

from cybersauce import fetchers
from cybersauce.fetchers import rss
from cybersauce.models import Config, Item, Source


@fetchers.fetcher("mastodon")
def fetch(source: Source, config: Config) -> list[Item]:
    url = source.url.rstrip("/") + ".rss"
    return rss.fetch_url(url, source.name, config)
