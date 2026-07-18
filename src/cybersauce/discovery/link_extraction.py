"""link_extraction adapter: mine vetted articles for links to potential
sources — X/Twitter handles, subreddits, and advertised RSS feeds.

Port of the old pipeline/discovery.extract_candidates, reading the vetted
items table incrementally (scratch cursor = last first_seen processed)
instead of "what this run fetched".
"""
from __future__ import annotations

import re
import sqlite3
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from cybersauce import store
from cybersauce.discovery import DiscoveryContext, adapter
from cybersauce.models import Observation

TWITTER_SKIP = {
    "i", "intent", "share", "search", "hashtag", "home", "explore",
    "notifications", "messages", "settings", "login", "signup",
    "privacy", "tos", "about", "help", "en", "download",
}

TWITTER_RE = re.compile(
    r"https?://(?:www\.)?(?:twitter\.com|x\.com)/([A-Za-z0-9_]{1,50})(?:/status/\d+)?", re.I
)
REDDIT_RE = re.compile(r"https?://(?:www\.)?reddit\.com/r/([A-Za-z0-9_]+)", re.I)
FEED_HREF_RE = re.compile(r"\.rss$|/feed/?$|\.xml$", re.I)

# A handle seen in more than this share of one source's items is a byline,
# not a story subject. Only meaningful once a source has a few items.
BYLINE_RATIO = 0.3
BYLINE_MIN_ITEMS = 3


def _domain(url: str) -> str:
    host = urlparse(url).netloc.lower()
    return host.removeprefix("www.")


def _second_level(url: str) -> str:
    """'bleepingcomputer' from https://www.bleepingcomputer.com/..."""
    parts = _domain(url).split(".")
    return parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")


def extract_observations(rows: list[sqlite3.Row]) -> list[Observation]:
    """One Observation per (candidate URL, citing article) pair, with byline
    and vanity-self-link noise suppressed."""
    observations: dict[tuple[str, str], Observation] = {}
    # (source, handle-lower) -> count, for byline suppression
    handle_counts: dict[tuple[str, str], int] = {}
    source_items: dict[str, int] = {}

    def observe(kind: str, handle: str, url: str, row: sqlite3.Row) -> None:
        # Vanity self-link: article on example.com pointing at @example
        if handle.lstrip("@").lower() == _second_level(row["link"]):
            return
        # Reddit self-link: post in r/sub pointing at r/sub (its own URL
        # appears in raw_html/summary)
        if kind == "reddit":
            citing = REDDIT_RE.match(row["link"])
            if citing and f"r/{citing.group(1).lower()}" == handle.lower():
                return
        key = (url.lower(), row["link"])
        observations.setdefault(
            key,
            Observation(
                kind=kind,
                handle=handle,
                url=url,
                provenance="link",
                evidence=f"linked from {row['link']}",
            ),
        )

    for row in rows:
        source_items[row["source"]] = source_items.get(row["source"], 0) + 1
        html = f"{row['raw_html']} {row['summary']}"

        for m in TWITTER_RE.finditer(html):
            h = m.group(1)
            if h.lower() in TWITTER_SKIP:
                continue
            handle_counts[(row["source"], h.lower())] = (
                handle_counts.get((row["source"], h.lower()), 0) + 1
            )
            observe("twitter", f"@{h}", f"https://x.com/{h}", row)

        for m in REDDIT_RE.finditer(html):
            sub = m.group(1)
            observe("reddit", f"r/{sub}", f"https://www.reddit.com/r/{sub}", row)

        if row["raw_html"] and "<" in row["raw_html"]:
            soup = BeautifulSoup(row["raw_html"], "html.parser")
            feed_links = [
                link.get("href", "")
                for link in soup.find_all("link", rel="alternate")
                if "rss" in (link.get("type") or "") or "atom" in (link.get("type") or "")
            ]
            feed_links += [
                a.get("href", "")
                for a in soup.find_all("a")
                if FEED_HREF_RE.search(a.get("href") or "")
            ]
            for href in feed_links:
                if href.startswith("http"):
                    observe("rss", _domain(href), href, row)

    # Byline suppression: drop handles that saturate a single source's items
    byline_handles = {
        handle
        for (source, handle), count in handle_counts.items()
        if source_items.get(source, 0) >= BYLINE_MIN_ITEMS
        and count / source_items[source] > BYLINE_RATIO
    }
    return [
        ob
        for ob in observations.values()
        if not (ob.kind == "twitter" and ob.handle.lstrip("@").lower() in byline_handles)
    ]


@adapter("link_extraction")
async def run(ctx: DiscoveryContext) -> list[Observation]:
    cursor = ctx.scratch.get("cursor", "")
    rows = store.select_vetted_since(ctx.conn, cursor)
    if not rows:
        return []
    if not ctx.dry_run:
        ctx.scratch["cursor"] = max(r["first_seen"] for r in rows)
    return extract_observations(rows)
