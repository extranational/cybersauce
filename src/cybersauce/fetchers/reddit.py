"""Reddit fetcher: subreddits expose RSS at /r/{sub}/.rss."""
from __future__ import annotations

from cybersauce import fetchers
from cybersauce.fetchers import rss
from cybersauce.models import Config, Item, Source


@fetchers.fetcher("reddit")
def fetch(source: Source, config: Config) -> list[Item]:
    sub = source.extra.get("subreddit")
    if not sub:
        raise ValueError("reddit source needs a 'subreddit' key")
    url = f"https://www.reddit.com/r/{sub}/.rss"
    return rss.fetch_url(url, source.name, config)
