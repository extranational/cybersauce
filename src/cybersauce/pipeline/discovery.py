"""Auto-discovery of new sources from links inside fetched articles.

Flow per run:
  extract_candidates(items)          -> raw observations, noise suppressed
  update_sightings(candidates, ...)  -> merge into state/discovered.json,
                                        promote to 'pending' at >=2 distinct
                                        article sightings
  (pending candidates go to the LLM inside the synthesis call)
  apply_verdicts(verdicts, ...)      -> accepted candidates gain a Source
                                        record that load_sources() merges in;
                                        rejected ones are never re-proposed
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from cybersauce.models import Candidate, Item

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

SIGHTING_THRESHOLD = 2  # distinct article URLs before we propose to the LLM


def _domain(url: str) -> str:
    host = urlparse(url).netloc.lower()
    return host.removeprefix("www.")


def _second_level(url: str) -> str:
    """'bleepingcomputer' from https://www.bleepingcomputer.com/..."""
    parts = _domain(url).split(".")
    return parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")


def extract_candidates(items: list[Item]) -> list[Candidate]:
    """One Candidate per discovered URL; sightings = distinct article links."""
    observations: dict[str, Candidate] = {}
    # (source, handle-lower) -> count, for byline suppression
    handle_counts: dict[tuple[str, str], int] = {}
    source_items: dict[str, int] = {}

    def observe(kind: str, handle: str, url: str, item: Item) -> None:
        # Vanity self-link: article on example.com pointing at @example
        if handle.lstrip("@").lower() == _second_level(item.link):
            return
        cand = observations.setdefault(
            url.lower(),
            Candidate(kind=kind, handle=handle, url=url),
        )
        if item.link and item.link not in cand.sightings:
            cand.sightings.append(item.link)

    for item in items:
        source_items[item.source] = source_items.get(item.source, 0) + 1
        html = f"{item.raw_html} {item.summary}"

        for m in TWITTER_RE.finditer(html):
            h = m.group(1)
            if h.lower() in TWITTER_SKIP:
                continue
            handle_counts[(item.source, h.lower())] = (
                handle_counts.get((item.source, h.lower()), 0) + 1
            )
            observe("twitter", f"@{h}", f"https://x.com/{h}", item)

        for m in REDDIT_RE.finditer(html):
            sub = m.group(1)
            observe("reddit", f"r/{sub}", f"https://www.reddit.com/r/{sub}", item)

        if item.raw_html and "<" in item.raw_html:
            soup = BeautifulSoup(item.raw_html, "html.parser")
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
                    observe("rss", _domain(href), href, item)

    # Byline suppression: drop handles that saturate a single source's items
    byline_handles = {
        handle
        for (source, handle), count in handle_counts.items()
        if source_items.get(source, 0) >= BYLINE_MIN_ITEMS
        and count / source_items[source] > BYLINE_RATIO
    }
    return [
        c
        for c in observations.values()
        if not (c.kind == "twitter" and c.handle.lstrip("@").lower() in byline_handles)
    ]


def update_sightings(
    candidates: list[Candidate], state: dict, known_urls: set[str]
) -> list[Candidate]:
    """Merge this run's observations into persistent state; return the
    candidates now pending LLM review. `known_urls` are already-configured
    source URLs (never re-proposed)."""
    now_iso = datetime.now(timezone.utc).isoformat()
    for cand in candidates:
        key = cand.url.lower()
        if key.rstrip("/") in known_urls or key in known_urls:
            continue
        entry = state.setdefault(
            key,
            {
                "kind": cand.kind,
                "handle": cand.handle,
                "url": cand.url,
                "sightings": [],
                "first_seen": now_iso,
                "status": "seen",
            },
        )
        if entry["status"] in ("accepted", "rejected"):
            continue
        for article_url in cand.sightings:
            if article_url not in entry["sightings"]:
                entry["sightings"].append(article_url)
        if len(entry["sightings"]) >= SIGHTING_THRESHOLD:
            entry["status"] = "pending"

    return [
        Candidate(
            kind=e["kind"],
            handle=e["handle"],
            url=e["url"],
            sightings=e["sightings"],
            first_seen=e["first_seen"],
            status="pending",
        )
        for e in state.values()
        if e["status"] == "pending"
    ]


def apply_verdicts(verdicts: list[dict], state: dict, nitter_enabled: bool) -> list[str]:
    """Apply LLM accept/reject verdicts; returns a log of what changed.
    Accepted candidates gain a `source` record that load_sources() merges."""
    log: list[str] = []
    for v in verdicts:
        key = str(v.get("url", "")).lower()
        verdict = v.get("verdict", "")
        entry = state.get(key)
        if entry is None or entry["status"] != "pending":
            continue
        if verdict == "reject":
            entry["status"] = "rejected"
            log.append(f"rejected {entry['handle']} ({v.get('reason', '')})")
        elif verdict == "accept":
            entry["status"] = "accepted"
            entry["source"] = _source_record(entry, nitter_enabled)
            log.append(f"accepted {entry['handle']} -> {entry['source']['type']}")
    return log


def _source_record(entry: dict, nitter_enabled: bool) -> dict:
    kind, handle, url = entry["kind"], entry["handle"], entry["url"]
    if kind == "twitter":
        bare = handle.lstrip("@")
        return {
            "name": f"@{bare} (X)",
            "type": "nitter",
            "handle": bare,
            # X only works when nitter rotation is on; park it disabled otherwise
            "enabled": nitter_enabled,
            "discovered": True,
        }
    if kind == "reddit":
        return {
            "name": handle,  # "r/sub"
            "type": "reddit",
            "subreddit": handle.removeprefix("r/"),
            "enabled": True,
            "discovered": True,
        }
    return {
        "name": f"{entry['handle']} (discovered)",
        "type": "rss",
        "url": url,
        "enabled": True,
        "discovered": True,
    }
