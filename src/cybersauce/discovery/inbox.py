"""inbox adapter: drain raw text drops into observations.

`cybersauce inbox add <text>` only stores the drop; this adapter parses it —
URL, bare domain, subreddit, or handle — and resolves URLs into concrete
followable sources (feed autodiscovery plus rel-me profile harvest). One
drop may emit several observations. Inbox provenance is user-vouched, so
candidates promote to pending immediately (threshold 1).
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from cybersauce import store
from cybersauce.discovery import DiscoveryContext, adapter
from cybersauce.discovery.link_extraction import (
    FEED_HREF_RE,
    REDDIT_RE,
    TWITTER_RE,
    _domain,
)
from cybersauce.models import Observation

SUBREDDIT_RE = re.compile(r"^r/([A-Za-z0-9_]+)$")
MASTODON_HANDLE_RE = re.compile(r"^@([A-Za-z0-9_]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})$")
TWITTER_HANDLE_RE = re.compile(r"^@([A-Za-z0-9_]{1,50})$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(/.*)?$")


def _ob(kind: str, handle: str, url: str, drop_text: str) -> Observation:
    return Observation(
        kind=kind,
        handle=handle,
        url=url,
        provenance="inbox",
        evidence=f"inbox drop: {drop_text[:120]}",
    )


async def resolve_drop(
    text: str, client: httpx.AsyncClient
) -> tuple[list[Observation], str | None]:
    """Parse one drop into observations; returns (observations, warning)."""
    text = text.strip()

    if m := SUBREDDIT_RE.match(text):
        sub = m.group(1)
        return [_ob("reddit", f"r/{sub}", f"https://www.reddit.com/r/{sub}", text)], None

    if m := MASTODON_HANDLE_RE.match(text):
        user, host = m.groups()
        return [_ob("mastodon", f"@{user}@{host}", f"https://{host}/@{user}", text)], None

    if m := TWITTER_HANDLE_RE.match(text):
        handle = m.group(1)
        return [_ob("twitter", f"@{handle}", f"https://x.com/{handle}", text)], None

    if m := REDDIT_RE.match(text):
        sub = m.group(1)
        return [_ob("reddit", f"r/{sub}", f"https://www.reddit.com/r/{sub}", text)], None

    if m := TWITTER_RE.match(text):
        handle = m.group(1)
        return [_ob("twitter", f"@{handle}", f"https://x.com/{handle}", text)], None

    if text.startswith(("http://", "https://")):
        url = text
    elif DOMAIN_RE.match(text):
        url = f"https://{text}"
    else:
        return [], f"could not parse inbox drop: {text!r}"

    # A URL that already looks like a feed needs no resolution
    if FEED_HREF_RE.search(urlparse(url).path):
        return [_ob("rss", _domain(url), url, text)], None
    return await _autodiscover(url, text, client)


async def _autodiscover(
    url: str, drop_text: str, client: httpx.AsyncClient
) -> tuple[list[Observation], str | None]:
    """Fetch the page; harvest advertised feeds and rel-me profile links."""
    try:
        resp = await client.get(url, timeout=10)
        resp.raise_for_status()
    except Exception as e:
        return [], f"inbox drop {drop_text!r}: fetch failed ({e})"

    soup = BeautifulSoup(resp.text, "html.parser")
    observations: list[Observation] = []
    seen_urls: set[str] = set()

    for link in soup.find_all("link", rel="alternate"):
        type_ = link.get("type") or ""
        href = link.get("href") or ""
        if href and ("rss" in type_ or "atom" in type_):
            feed_url = urljoin(url, href)
            if feed_url.lower() not in seen_urls:
                seen_urls.add(feed_url.lower())
                observations.append(_ob("rss", _domain(url), feed_url, drop_text))

    # rel-me profile links: the site vouching for its own social presence
    for a in soup.find_all(["a", "link"], rel="me"):
        href = a.get("href") or ""
        if m := TWITTER_RE.match(href):
            handle = m.group(1)
            observations.append(
                _ob("twitter", f"@{handle}", f"https://x.com/{handle}", drop_text)
            )
        elif m := re.match(r"https?://([A-Za-z0-9.-]+)/@([A-Za-z0-9_]+)/?$", href):
            host, user = m.groups()
            observations.append(
                _ob("mastodon", f"@{user}@{host}", f"https://{host}/@{user}", drop_text)
            )

    if not observations:
        return [], f"inbox drop {drop_text!r}: no feed or profile found at {url}"
    return observations, None


@adapter("inbox")
async def run(ctx: DiscoveryContext) -> list[Observation]:
    drops = store.unprocessed_drops(ctx.conn)
    observations: list[Observation] = []
    processed: list[int] = []
    for drop in drops:
        obs, warning = await resolve_drop(drop["text"], ctx.client)
        if warning:
            print(f"  ! {warning}")
        observations.extend(obs)
        processed.append(drop["id"])
    if not ctx.dry_run:
        store.mark_drops_processed(ctx.conn, processed)
    return observations
