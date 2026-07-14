"""Item identity for deduplication. The seen-cache machinery this module
used to hold now lives in the items table (see store.py); only the key
derivation remains."""
from __future__ import annotations

import hashlib
import re

from cybersauce.models import Item


def item_key(item: Item) -> str:
    """Stable dedup key: normalized URL, else SHA1 of the lowercased title."""
    url = item.link.strip()
    if url:
        url = url.split("#")[0].rstrip("/")
        url = re.sub(r"[?&](utm_[^&]+|ref=[^&]+)", "", url)
        return url.lower()
    title = item.title.strip().lower()
    return "title:" + hashlib.sha1(title.encode()).hexdigest()
