"""TinyFish client: request shape, retry policy, key hygiene. All transports
are fakes; nothing here touches the network."""
import json

import httpx
import pytest

from cybersauce.pipeline import tinyfish
from cybersauce.pipeline.tinyfish import ProviderError, RateLimiter, TinyFishClient

KEY = "fake-key-do-not-use"


def _client(handler, sleeps=None):
    http = httpx.Client(transport=httpx.MockTransport(handler))
    return TinyFishClient(
        KEY, http,
        search_limiter=RateLimiter(1000), fetch_limiter=RateLimiter(1000),
        sleep=(sleeps.append if sleeps is not None else (lambda s: None)),
    )


def test_search_request_shape():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["url"] = f"{request.url.scheme}://{request.url.host}"
        seen["params"] = dict(request.url.params)
        seen["key"] = request.headers.get("X-API-Key")
        return httpx.Response(200, json={"results": []})

    _client(handler).search("ivanti epmm", 5)
    assert seen == {
        "method": "GET",
        "url": "https://api.search.tinyfish.ai",
        "params": {"query": "ivanti epmm", "location": "US"},
        "key": KEY,
    }


def test_fetch_request_shape():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["url"] = f"{request.url.scheme}://{request.url.host}"
        seen["key"] = request.headers.get("X-API-Key")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"results": [], "errors": []})

    _client(handler).fetch(["https://a.test/x"])
    assert seen["method"] == "POST"
    assert seen["url"] == "https://api.fetch.tinyfish.ai"
    assert seen["key"] == KEY
    assert seen["body"] == {
        "urls": ["https://a.test/x"], "format": "html", "links": True,
        "ttl": 0, "per_url_timeout_ms": 30000,
    }


def test_fetch_rejects_more_than_ten_urls():
    client = _client(lambda r: httpx.Response(200, json={}))
    with pytest.raises(ProviderError):
        client.fetch([f"https://a.test/{i}" for i in range(11)])
    with pytest.raises(ProviderError):
        client.fetch([])


def test_search_trims_to_count_and_maps_fields():
    body = {"results": [
        {"url": f"https://a.test/{i}", "title": f"t{i}", "snippet": f"s{i}"}
        for i in range(8)
    ] + [{"title": "no url"}]}
    out = _client(lambda r: httpx.Response(200, json=body)).search("q", 3)
    assert out == [
        {"url": f"https://a.test/{i}", "title": f"t{i}", "snippet": f"s{i}"}
        for i in range(3)
    ]


def test_429_honours_retry_after_and_counts_retries():
    calls, sleeps = [], []

    def handler(request):
        calls.append(1)
        if len(calls) < 3:
            return httpx.Response(429, headers={"Retry-After": "7"})
        return httpx.Response(200, json={"results": []})

    assert _client(handler, sleeps).search("q") == []
    assert len(calls) == 3
    assert sleeps == [7.0, 7.0]


def test_retry_after_is_capped():
    calls, sleeps = [], []

    def handler(request):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "86400"})
        return httpx.Response(200, json={"results": []})

    _client(handler, sleeps).search("q")
    assert sleeps == [tinyfish.MAX_RETRY_AFTER_SECONDS]


def test_5xx_retries_then_raises_without_leaking_key():
    calls, sleeps = [], []

    def handler(request):
        calls.append(1)
        return httpx.Response(503, text=f"upstream said {KEY}")

    with pytest.raises(ProviderError) as exc:
        _client(handler, sleeps).search("q")
    assert len(calls) == tinyfish.RETRIES + 1
    assert len(sleeps) == tinyfish.RETRIES
    assert KEY not in str(exc.value)


def test_4xx_other_than_429_is_not_retried():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(401)

    with pytest.raises(ProviderError):
        _client(handler).search("q")
    assert len(calls) == 1


def test_transport_error_is_provider_error_without_key():
    def handler(request):
        raise httpx.ConnectError(f"cannot reach host with {KEY}")

    with pytest.raises(ProviderError) as exc:
        _client(handler).search("q")
    assert KEY not in str(exc.value)


def test_200_with_non_json_raises():
    client = _client(lambda r: httpx.Response(200, text="<html>captive portal</html>"))
    with pytest.raises(ProviderError):
        client.search("q")
    with pytest.raises(ProviderError):
        client.fetch(["https://a.test/x"])


def test_200_with_json_array_raises():
    with pytest.raises(ProviderError):
        _client(lambda r: httpx.Response(200, json=[1, 2])).search("q")


def test_extract_content_tries_content_text_markdown_in_order():
    assert tinyfish.extract_content({"content": "a", "text": "b"}) == "a"
    assert tinyfish.extract_content({"text": "b", "markdown": "c"}) == "b"
    assert tinyfish.extract_content({"markdown": "c"}) == "c"
    assert tinyfish.extract_content({"content": "  ", "html": "x"}) is None
    assert tinyfish.extract_content("not a dict") is None


def test_rate_limiter_blocks_when_window_is_full():
    now = [0.0]
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    limiter = RateLimiter(2, clock=lambda: now[0], sleep=sleep)
    limiter.acquire()
    limiter.acquire()
    assert sleeps == []
    limiter.acquire()  # third in the same minute must wait for the first to age out
    assert sleeps == [60.0]


def test_rate_limiter_counts_units():
    now = [0.0]
    sleeps = []
    limiter = RateLimiter(
        10, clock=lambda: now[0],
        sleep=lambda s: (sleeps.append(s), now.__setitem__(0, now[0] + s)),
    )
    limiter.acquire(8)
    limiter.acquire(2)
    assert sleeps == []
    limiter.acquire(1)
    assert sleeps == [60.0]
