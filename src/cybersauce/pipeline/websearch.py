"""Brave web search for story enrichment, with the paywall blocklist applied
before any result reaches a fetch or an LLM."""
from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

BRAVE_URL = "https://api.search.brave.com/res/v1/web/search"


@dataclass
class SearchResult:
    url: str
    title: str
    snippet: str


def search(
    query: str, client: httpx.Client, count: int = 5, freshness: str = "pw"
) -> list[SearchResult]:
    """Best-effort: no key or any failure returns [] (enrichment degrades).

    `freshness` is Brave's recency filter — 'pw' (past week) for the live path,
    widened by the backfill, which replays stories older than a week.
    """
    api_key = os.environ.get("BRAVE_SEARCH_API_KEY", "").strip()
    if not api_key:
        return []
    try:
        resp = client.get(
            BRAVE_URL,
            params={"q": query, "count": count, "freshness": freshness},
            headers={"X-Subscription-Token": api_key, "Accept": "application/json"},
            timeout=10,
        )
        resp.raise_for_status()
        raw = resp.json().get("web", {}).get("results", [])
    except Exception:
        return []
    return [
        SearchResult(url=r.get("url", ""), title=r.get("title", ""),
                     snippet=r.get("description", ""))
        for r in raw
        if r.get("url")
    ]


def is_paywalled(url: str, domains: list[str]) -> bool:
    host = urlparse(url).netloc.lower()
    return any(host == d or host.endswith("." + d) for d in domains)


def strip_paywalled(results: list[SearchResult], domains: list[str]) -> list[SearchResult]:
    return [r for r in results if not is_paywalled(r.url, domains)]
