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


# --- provider dispatch ------------------------------------------------------

def _tinyfish_config(**search):
    from conftest import make_config
    return make_config(search={"provider": "tinyfish", **search})


def _fake_tinyfish(monkeypatch, handler):
    """Route tinyfish.default_client() through a MockTransport."""
    from cybersauce.pipeline import tinyfish
    monkeypatch.setattr(tinyfish, "default_client", lambda: tinyfish.TinyFishClient(
        "fake-key", httpx.Client(transport=httpx.MockTransport(handler)),
        search_limiter=tinyfish.RateLimiter(1000),
        fetch_limiter=tinyfish.RateLimiter(1000), sleep=lambda s: None))


def _brave_must_not_run(request):
    raise AssertionError("Brave must not be called on the tinyfish arm")


def test_search_brave_provider_and_unset_hit_brave(monkeypatch):
    from conftest import make_config
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    for cfg in (None, make_config(), make_config(search={"provider": "brave"})):
        urls = []

        def handler(request):
            urls.append(f"{request.url.scheme}://{request.url.host}{request.url.path}")
            return httpx.Response(200, json=BRAVE_BODY)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        results = websearch.search("q", client, config=cfg)
        assert urls == [websearch.BRAVE_URL]
        assert results[0].url == "https://www.bleepingcomputer.com/a"


def test_search_tinyfish_provider_maps_results(monkeypatch):
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "brave-key")
    seen = {}

    def tf_handler(request):
        seen["host"] = request.url.host
        seen["query"] = request.url.params.get("query")
        return httpx.Response(200, json={"results": [
            {"url": "https://a.test/1", "title": "T1", "snippet": "S1"},
            {"url": "https://a.test/2", "title": "T2", "snippet": "S2"},
        ]})

    _fake_tinyfish(monkeypatch, tf_handler)
    brave = httpx.Client(transport=httpx.MockTransport(_brave_must_not_run))
    results = websearch.search("ivanti", brave, config=_tinyfish_config())
    assert seen == {"host": "api.search.tinyfish.ai", "query": "ivanti"}
    assert results == [
        websearch.SearchResult("https://a.test/1", "T1", "S1"),
        websearch.SearchResult("https://a.test/2", "T2", "S2"),
    ]


def test_search_tinyfish_uses_configured_count(monkeypatch):
    body = {"results": [{"url": f"https://a.test/{i}", "title": "", "snippet": ""}
                        for i in range(9)]}
    _fake_tinyfish(monkeypatch, lambda r: httpx.Response(200, json=body))
    brave = httpx.Client(transport=httpx.MockTransport(_brave_must_not_run))
    results = websearch.search("q", brave, config=_tinyfish_config(tinyfish_count=2))
    assert len(results) == 2


def test_search_tinyfish_failure_returns_empty(monkeypatch):
    _fake_tinyfish(monkeypatch, lambda r: httpx.Response(500))
    brave = httpx.Client(transport=httpx.MockTransport(_brave_must_not_run))
    assert websearch.search("q", brave, config=_tinyfish_config()) == []


def test_search_tinyfish_without_key_returns_empty(monkeypatch):
    monkeypatch.delenv("TINYFISH_API_KEY", raising=False)
    brave = httpx.Client(transport=httpx.MockTransport(_brave_must_not_run))
    assert websearch.search("q", brave, config=_tinyfish_config()) == []


def test_search_tinyfish_skips_results_without_a_url(monkeypatch):
    """A malformed entry must not sink the whole query: keep the good ones."""
    monkeypatch.setenv("TINYFISH_API_KEY", "tf-key")
    _fake_tinyfish(monkeypatch, lambda r: httpx.Response(200, json={"results": [
        {"title": "no url here", "snippet": "S0"},
        {"url": "", "title": "empty url", "snippet": "S1"},
        {"url": "https://a.test/ok", "title": "T2", "snippet": "S2"},
    ]}))
    brave = httpx.Client(transport=httpx.MockTransport(_brave_must_not_run))
    results = websearch.search("q", brave, config=_tinyfish_config())
    assert [(r.url, r.title) for r in results] == [("https://a.test/ok", "T2")]
