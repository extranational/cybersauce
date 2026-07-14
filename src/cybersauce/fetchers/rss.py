"""RSS/Atom fetcher — the workhorse behind rss, mastodon, and reddit types."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import feedparser
import httpx
from bs4 import BeautifulSoup

from cybersauce import fetchers
from cybersauce.models import Config, Item, Source

MAX_ENTRIES = 20
SUMMARY_CHARS = 800


def parse_feed_bytes(content: bytes, source_name: str, lookback_hours: int) -> list[Item]:
    feed = feedparser.parse(content)
    if feed.bozo and not feed.entries:
        raise ValueError(f"feed parse failed: {feed.get('bozo_exception', 'no entries')}")
    cutoff = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    items: list[Item] = []
    for entry in feed.entries[:MAX_ENTRIES]:
        title = entry.get("title", "No Title").strip()
        link = entry.get("link", "")
        raw_html = entry.get("summary", entry.get("description", ""))
        summary = ""
        if raw_html:
            soup = BeautifulSoup(raw_html, "html.parser")
            summary = soup.get_text(separator=" ", strip=True)[:SUMMARY_CHARS]
        published = None
        for attr in ("published_parsed", "updated_parsed", "created_parsed"):
            val = getattr(entry, attr, None)
            if val:
                try:
                    published = datetime(*val[:6], tzinfo=timezone.utc)
                    break
                except (ValueError, TypeError):
                    pass
        # Undated items pass through; the items table prevents repeats.
        if published is None or published >= cutoff:
            items.append(
                Item(
                    source=source_name,
                    title=title,
                    link=link,
                    summary=summary,
                    raw_html=raw_html,
                    published=published,
                )
            )
    return items


async def fetch_url(
    url: str,
    source_name: str,
    config: Config,
    client: httpx.AsyncClient,
    timeout: float = 10,
) -> list[Item]:
    resp = await client.get(url, timeout=timeout)
    resp.raise_for_status()
    return parse_feed_bytes(resp.content, source_name, config.lookback_hours)


async def fetch_url_via_curl(url: str, source_name: str, config: Config) -> list[Item]:
    """Some CDNs (e.g. Akamai on cisa.gov) 403 Python's TLS fingerprint but
    accept real curl. Sources opt in with `curl: true`."""
    proc = await asyncio.create_subprocess_exec(
        "curl", "-sL", "--max-time", "15", "-A", fetchers.UA, url,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=20)
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError("curl timed out")
    if proc.returncode != 0 or not stdout:
        raise RuntimeError(f"curl failed (rc={proc.returncode})")
    return parse_feed_bytes(stdout, source_name, config.lookback_hours)


@fetchers.fetcher("rss")
async def fetch(source: Source, config: Config, client: httpx.AsyncClient) -> list[Item]:
    if source.extra.get("curl"):
        return await fetch_url_via_curl(source.url, source.name, config)
    return await fetch_url(source.url, source.name, config, client)
