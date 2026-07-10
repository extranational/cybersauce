"""Seen-cache deduplication, ported from the Manus version.

The cache is only persisted by the caller after a successful post, so a
failed run retries the same items next time.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cybersauce.models import Item
from cybersauce.state import load_json, state_path

SEEN_CACHE_FILE = "seen_cache.json"
SEEN_EXPIRY_DAYS = 14


def item_key(item: Item) -> str:
    """Stable dedup key: normalized URL, else SHA1 of the lowercased title."""
    url = item.link.strip()
    if url:
        url = url.split("#")[0].rstrip("/")
        url = re.sub(r"[?&](utm_[^&]+|ref=[^&]+)", "", url)
        return url.lower()
    title = item.title.strip().lower()
    return "title:" + hashlib.sha1(title.encode()).hexdigest()


def load_seen_cache(root: Path) -> dict:
    cache = load_json(state_path(root, SEEN_CACHE_FILE), {})
    cutoff = (datetime.now(timezone.utc) - timedelta(days=SEEN_EXPIRY_DAYS)).isoformat()
    return {k: v for k, v in cache.items() if v.get("seen_at", "") >= cutoff}


def filter_new(items: list[Item], cache: dict) -> tuple[list[Item], dict]:
    """Split out unseen items; `pending` holds their cache entries, which the
    caller merges + saves only after the report posts successfully."""
    new_items: list[Item] = []
    pending: dict = {}
    now_iso = datetime.now(timezone.utc).isoformat()
    for item in items:
        key = item_key(item)
        if key and key not in cache and key not in pending:
            new_items.append(item)
            pending[key] = {
                "seen_at": now_iso,
                "title": item.title[:120],
                "source": item.source,
            }
    return new_items, pending
