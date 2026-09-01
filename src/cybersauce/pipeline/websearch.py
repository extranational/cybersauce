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
    query: str, client: httpx.Client, count: int = 5, freshness: str = "pm"
) -> list[SearchResult]:
    """Best-effort: no key or any failure returns [] (enrichment degrades).

    `freshness` is Brave's recency filter. Past-MONTH, not past-week: a primary
    document predates the coverage citing it by definition, so 'pw' hid the
    exact documents source-first enrichment exists to find. Named as a
    contributing factor in the 2026-08-03 source-first spec and widened
    2026-08-31.

    Still bounded rather than removed. The recency gate downstream
    (enrich._gate_recency) fails OPEN on a page with no resolvable date, so it
    cannot be relied on to catch an old canonical page that search surfaces as
    *coverage*; the bound here is what keeps that field narrow.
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
