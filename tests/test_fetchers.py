from datetime import timezone
from pathlib import Path

import httpx
import pytest

from cybersauce import fetchers
from cybersauce.fetchers import FETCHERS, fetch_all, reddit, rss
from cybersauce.models import Source

from conftest import make_client, make_config

FIXTURES = Path(__file__).parent / "fixtures"


def serve_fixture(name: str, requests: list | None = None):
    body = (FIXTURES / name).read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        if requests is not None:
            requests.append(request)
        return httpx.Response(200, content=body)

    return handler


def test_registry_has_all_types():
    assert set(FETCHERS) == {"rss", "mastodon", "reddit", "nitter", "tenable_connect", "kev"}


async def test_rss_parses_real_feed():
    requests: list = []
    src = Source(name="Krebs", type="rss", url="https://krebsonsecurity.com/feed/")
    async with make_client(serve_fixture("krebs.rss.xml", requests)) as client:
        items = await FETCHERS["rss"](src, make_config(), client)
    assert items and len(items) <= rss.MAX_ENTRIES
    assert all(i.source == "Krebs" for i in items)
    assert all(i.title and i.link.startswith("http") for i in items)
    assert all(i.published is None or i.published.tzinfo == timezone.utc for i in items)
    assert all(len(i.summary) <= rss.SUMMARY_CHARS for i in items)
    assert "<" not in items[0].summary  # HTML stripped
    assert requests[0].headers["User-Agent"] == fetchers.UA


async def test_rss_feed_parse_failure_raises():
    src = Source(name="Broken", type="rss", url="https://broken.example/feed")
    async with make_client(lambda r: httpx.Response(200, content=b"not a feed")) as client:
        with pytest.raises(ValueError, match="feed parse failed"):
            await FETCHERS["rss"](src, make_config(), client)


async def test_rss_http_error_raises():
    src = Source(name="Walled", type="rss", url="https://walled.example/feed")
    async with make_client(lambda r: httpx.Response(403)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await FETCHERS["rss"](src, make_config(), client)


async def test_mastodon_derives_rss_url():
    requests: list = []
    src = Source(
        name="@briankrebs@infosec.exchange",
        type="mastodon",
        url="https://infosec.exchange/@briankrebs",
    )
    async with make_client(serve_fixture("mastodon_briankrebs.rss.xml", requests)) as client:
        items = await FETCHERS["mastodon"](src, make_config(), client)
    assert str(requests[0].url) == "https://infosec.exchange/@briankrebs.rss"
    assert items and items[0].source == "@briankrebs@infosec.exchange"


async def test_reddit_derives_rss_url(monkeypatch):
    monkeypatch.setattr(reddit, "SPACING", 0)
    requests: list = []
    src = Source(name="r/netsec", type="reddit", extra={"subreddit": "netsec"})
    async with make_client(serve_fixture("reddit_netsec.rss.xml", requests)) as client:
        items = await FETCHERS["reddit"](src, make_config(), client)
    assert str(requests[0].url) == "https://www.reddit.com/r/netsec/.rss"
    assert items and items[0].source == "r/netsec"


async def test_reddit_retries_once_on_429(monkeypatch):
    monkeypatch.setattr(reddit, "SPACING", 0)
    monkeypatch.setattr(reddit, "RETRY_DELAY", 0)
    body = (FIXTURES / "reddit_netsec.rss.xml").read_bytes()
    calls: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(429)
        return httpx.Response(200, content=body)

    src = Source(name="r/netsec", type="reddit", extra={"subreddit": "netsec"})
    async with make_client(handler) as client:
        items = await FETCHERS["reddit"](src, make_config(), client)
    assert len(calls) == 2 and items


async def test_nitter_rotates_instances():
    body = (FIXTURES / "krebs.rss.xml").read_bytes()
    requests: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.host == "nitter.one":
            return httpx.Response(503)
        return httpx.Response(200, content=body)

    src = Source(name="@GossiTheDog (X)", type="nitter", extra={"handle": "GossiTheDog"})
    async with make_client(handler) as client:
        items = await FETCHERS["nitter"](src, make_config(), client)
    assert [r.url.host for r in requests] == ["nitter.one", "nitter.two"]
    assert str(requests[1].url) == "https://nitter.two/GossiTheDog/rss"
    assert items


async def test_nitter_all_instances_fail():
    src = Source(name="@x (X)", type="nitter", extra={"handle": "somehandle"})
    async with make_client(lambda r: httpx.Response(503)) as client:
        with pytest.raises(RuntimeError, match="all instances failed for @somehandle"):
            await FETCHERS["nitter"](src, make_config(), client)


async def test_tenable_connect_flow():
    page = (FIXTURES / "tenable_page.html").read_bytes()
    api = (FIXTURES / "tenable_api.json").read_bytes()
    requests: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.startswith("/api/"):
            assert request.headers["Authorization"] == "Bearer test-crawler-token-abc123"
            return httpx.Response(200, content=api)
        return httpx.Response(200, content=page)

    src = Source(
        name="Tenable Connect Vulnerability Watch",
        type="tenable_connect",
        url="https://connect.tenable.com/category/news-you-need/discussions/vulnerability-watch",
    )
    async with make_client(handler) as client:
        items = await FETCHERS["tenable_connect"](src, make_config(), client)
    # 5-year lookback keeps the 2026 post, drops the 2020 one
    assert [i.title for i in items] == ["CVE-2026-1234: Critical RCE in ExampleServer"]
    assert items[0].summary.startswith("A critical remote code execution flaw")
    assert "<" not in items[0].summary
    assert len(requests) == 2


async def test_fetch_all_collects_errors_and_skips():
    body = (FIXTURES / "krebs.rss.xml").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "bad.example":
            return httpx.Response(500)
        return httpx.Response(200, content=body)

    sources = [
        Source(name="Good", type="rss", url="https://good.example/feed"),
        Source(name="Bad", type="rss", url="https://bad.example/feed"),
        Source(name="Disabled", type="rss", url="https://good.example/feed", enabled=False),
        Source(name="@x (X)", type="nitter", extra={"handle": "x"}),
    ]
    async with make_client(handler) as client:
        items, errors = await fetch_all(sources, make_config(nitter_enabled=False), client)
    assert {i.source for i in items} == {"Good"}  # nitter gated off, Disabled skipped
    assert len(errors) == 1 and errors[0].startswith("Bad:")


async def test_fetch_all_serializes_same_host():
    """Two sources on one host must never overlap in flight."""
    import asyncio

    body = (FIXTURES / "krebs.rss.xml").read_bytes()
    in_flight = {"shared.example": 0}
    max_seen = {"shared.example": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host in in_flight:
            in_flight[host] += 1
            max_seen[host] = max(max_seen[host], in_flight[host])
            await asyncio.sleep(0.01)
            in_flight[host] -= 1
        return httpx.Response(200, content=body)

    sources = [
        Source(name="A", type="rss", url="https://shared.example/a/feed"),
        Source(name="B", type="rss", url="https://shared.example/b/feed"),
        Source(name="C", type="rss", url="https://other.example/feed"),
    ]
    async with make_client(handler) as client:
        items, errors = await fetch_all(sources, make_config(), client)
    assert not errors and len({i.source for i in items}) == 3
    assert max_seen["shared.example"] == 1
