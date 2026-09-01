"""Brave search client and paywall domain filtering."""
import httpx
import pytest

from cybersauce.pipeline import websearch

BRAVE_BODY = {"web": {"results": [
    {"url": "https://www.bleepingcomputer.com/a", "title": "Deep dive", "description": "detail"},
    {"url": "https://www.nytimes.com/b", "title": "Paywalled", "description": "x"},
]}}


def test_search_parses_results(monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    seen = {}
    def handler(request):
        seen["token"] = request.headers.get("X-Subscription-Token")
        return httpx.Response(200, json=BRAVE_BODY)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    results = websearch.search("ivanti epmm CVE-2026-4427", client)
    assert seen["token"] == "key"
    assert results[0].url == "https://www.bleepingcomputer.com/a"
    assert results[0].title == "Deep dive"


def test_search_no_key_returns_empty(monkeypatch):
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    assert websearch.search("q", client) == []


def test_search_http_failure_returns_empty(monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(429)))
    assert websearch.search("q", client) == []


def test_is_paywalled_subdomains():
    domains = ["nytimes.com"]
    assert websearch.is_paywalled("https://www.nytimes.com/x", domains) is True
    assert websearch.is_paywalled("https://cooking.nytimes.com/x", domains) is True
    assert websearch.is_paywalled("https://notnytimes.com/x", domains) is False


def test_strip_paywalled():
    results = [websearch.SearchResult(r["url"], r["title"], r["description"])
               for r in BRAVE_BODY["web"]["results"]]
    kept = websearch.strip_paywalled(results, ["nytimes.com"])
    assert [r.url for r in kept] == ["https://www.bleepingcomputer.com/a"]


def test_search_defaults_to_past_month(monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    seen = {}

    def handler(request):
        seen["freshness"] = request.url.params.get("freshness")
        return httpx.Response(200, json={"web": {"results": []}})

    websearch.search("q", httpx.Client(transport=httpx.MockTransport(handler)))
    assert seen["freshness"] == "pm"


def test_search_accepts_a_wider_freshness(monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    seen = {}

    def handler(request):
        seen["freshness"] = request.url.params.get("freshness")
        return httpx.Response(200, json={"web": {"results": []}})

    websearch.search("q", httpx.Client(transport=httpx.MockTransport(handler)),
                     freshness="py")
    assert seen["freshness"] == "py"
