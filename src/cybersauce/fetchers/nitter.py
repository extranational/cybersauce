"""X/Twitter via Nitter instances — best-effort, rotates until one works."""
from __future__ import annotations

from cybersauce import fetchers
from cybersauce.fetchers import rss
from cybersauce.models import Config, Item, Source

INSTANCE_TIMEOUT = 5


@fetchers.fetcher("nitter")
def fetch(source: Source, config: Config) -> list[Item]:
    handle = source.extra.get("handle")
    if not handle:
        raise ValueError("nitter source needs a 'handle' key")
    for instance in config.nitter_instances:
        url = f"https://{instance}/{handle}/rss"
        try:
            return rss.fetch_url(url, source.name, config, timeout=INSTANCE_TIMEOUT)
        except Exception:
            continue
    raise RuntimeError(f"nitter: all instances failed for @{handle}")
