"""Feed-link extraction shared by the discovery adapters.

Pure parsing, no network: callers own the fetch and its error handling. The
inbox adapter treats any fetch failure alike; search_results needs the status
code to tell a permanently dead domain from a rate-limited one.
"""
from __future__ import annotations

from urllib.parse import urljoin

from bs4 import BeautifulSoup


def feed_links(soup: BeautifulSoup, base_url: str) -> list[str]:
    """Advertised RSS/Atom feed URLs on a page, absolute and de-duplicated."""
    out: list[str] = []
    seen: set[str] = set()
    for link in soup.find_all("link", rel="alternate"):
        type_ = link.get("type") or ""
        href = link.get("href") or ""
        if not href or not ("rss" in type_ or "atom" in type_):
            continue
        url = urljoin(base_url, href)
        if url.lower() in seen:
            continue
        seen.add(url.lower())
        out.append(url)
    return out
