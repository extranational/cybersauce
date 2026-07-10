from datetime import timezone
from pathlib import Path

import httpx
import pytest

from cybersauce import fetchers
from cybersauce.fetchers import FETCHERS, fetch_all, rss
from cybersauce.models import Config, Source

FIXTURES = Path(__file__).parent / "fixtures"

# Generous lookback so static fixtures don't age out of tests.
FIVE_YEARS_HOURS = 24 * 365 * 5


def make_config(**overrides) -> Config:
    defaults = dict(
        root=Path("."),
        slack_channel="C123",
        model="openai/gpt-4.1-mini",
        base_url="https://openrouter.ai/api/v1",
        lookback_hours=FIVE_YEARS_HOURS,
        timezone="America/Los_Angeles",
        nitter_enabled=True,
        nitter_instances=["nitter.one", "nitter.two"],
    )
    defaults.update(overrides)
    return Config(**defaults)


def mock_httpx_get(monkeypatch, handler):
    """Route module-level httpx.get through a MockTransport."""
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)

    def fake_get(url, **kwargs):
        return client.get(url, headers=kwargs.get("headers"))

    monkeypatch.setattr(httpx, "get", fake_get)


def serve_fixture(name: str, requests: list | None = None):
    body = (FIXTURES / name).read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        if requests is not None:
            requests.append(request)
        return httpx.Response(200, content=body)

    return handler


def test_registry_has_all_types():
    assert set(FETCHERS) == {"rss", "mastodon", "reddit", "nitter", "tenable_connect"}


def test_rss_parses_real_feed(monkeypatch):
    requests: list = []
    mock_httpx_get(monkeypatch, serve_fixture("krebs.rss.xml", requests))
    src = Source(name="Krebs", type="rss", url="https://krebsonsecurity.com/feed/")
    items = FETCHERS["rss"](src, make_config())
    assert items and len(items) <= rss.MAX_ENTRIES
    assert all(i.source == "Krebs" for i in items)
    assert all(i.title and i.link.startswith("http") for i in items)
    assert all(i.published is None or i.published.tzinfo == timezone.utc for i in items)
    assert all(len(i.summary) <= rss.SUMMARY_CHARS for i in items)
    assert "<" not in items[0].summary  # HTML stripped
    assert requests[0].headers["User-Agent"] == fetchers.UA


def test_rss_feed_parse_failure_raises(monkeypatch):
    def handler(request):
        return httpx.Response(200, content=b"this is not a feed at all")

    mock_httpx_get(monkeypatch, handler)
    src = Source(name="Broken", type="rss", url="https://broken.example/feed")
    with pytest.raises(ValueError, match="feed parse failed"):
        FETCHERS["rss"](src, make_config())


def test_rss_http_error_raises(monkeypatch):
    mock_httpx_get(monkeypatch, lambda r: httpx.Response(403))
    src = Source(name="Walled", type="rss", url="https://walled.example/feed")
    with pytest.raises(httpx.HTTPStatusError):
        FETCHERS["rss"](src, make_config())


def test_mastodon_derives_rss_url(monkeypatch):
    requests: list = []
    mock_httpx_get(monkeypatch, serve_fixture("mastodon_briankrebs.rss.xml", requests))
    src = Source(
        name="@briankrebs@infosec.exchange",
        type="mastodon",
        url="https://infosec.exchange/@briankrebs",
    )
    items = FETCHERS["mastodon"](src, make_config())
    assert str(requests[0].url) == "https://infosec.exchange/@briankrebs.rss"
    assert items and items[0].source == "@briankrebs@infosec.exchange"


def test_reddit_derives_rss_url(monkeypatch):
    requests: list = []
    mock_httpx_get(monkeypatch, serve_fixture("reddit_netsec.rss.xml", requests))
    src = Source(name="r/netsec", type="reddit", extra={"subreddit": "netsec"})
    items = FETCHERS["reddit"](src, make_config())
    assert str(requests[0].url) == "https://www.reddit.com/r/netsec/.rss"
    assert items and items[0].source == "r/netsec"


def test_nitter_rotates_instances(monkeypatch):
    body = (FIXTURES / "krebs.rss.xml").read_bytes()
    requests: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.host == "nitter.one":
            return httpx.Response(503)
        return httpx.Response(200, content=body)

    mock_httpx_get(monkeypatch, handler)
    src = Source(name="@GossiTheDog (X)", type="nitter", extra={"handle": "GossiTheDog"})
    items = FETCHERS["nitter"](src, make_config())
    assert [r.url.host for r in requests] == ["nitter.one", "nitter.two"]
    assert str(requests[1].url) == "https://nitter.two/GossiTheDog/rss"
    assert items


def test_nitter_all_instances_fail(monkeypatch):
    mock_httpx_get(monkeypatch, lambda r: httpx.Response(503))
    src = Source(name="@x (X)", type="nitter", extra={"handle": "somehandle"})
    with pytest.raises(RuntimeError, match="all instances failed for @somehandle"):
        FETCHERS["nitter"](src, make_config())


def test_tenable_connect_flow(monkeypatch):
    page = (FIXTURES / "tenable_page.html").read_bytes()
    api = (FIXTURES / "tenable_api.json").read_bytes()
    requests: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.startswith("/api/"):
            assert request.headers["Authorization"] == "Bearer test-crawler-token-abc123"
            return httpx.Response(200, content=api)
        return httpx.Response(200, content=page)

    mock_httpx_get(monkeypatch, handler)
    src = Source(
        name="Tenable Connect Vulnerability Watch",
        type="tenable_connect",
        url="https://connect.tenable.com/category/news-you-need/discussions/vulnerability-watch",
    )
    items = FETCHERS["tenable_connect"](src, make_config())
    # 5-year lookback keeps the 2026 post, drops the 2020 one
    assert [i.title for i in items] == ["CVE-2026-1234: Critical RCE in ExampleServer"]
    assert items[0].summary.startswith("A critical remote code execution flaw")
    assert "<" not in items[0].summary
    assert len(requests) == 2


def test_fetch_all_collects_errors_and_skips(monkeypatch):
    body = (FIXTURES / "krebs.rss.xml").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "bad.example":
            return httpx.Response(500)
        return httpx.Response(200, content=body)

    mock_httpx_get(monkeypatch, handler)
    sources = [
        Source(name="Good", type="rss", url="https://good.example/feed"),
        Source(name="Bad", type="rss", url="https://bad.example/feed"),
        Source(name="Disabled", type="rss", url="https://good.example/feed", enabled=False),
        Source(name="@x (X)", type="nitter", extra={"handle": "x"}),
    ]
    items, errors = fetch_all(sources, make_config(nitter_enabled=False))
    assert {i.source for i in items} == {"Good"}  # nitter gated off, Disabled skipped
    assert len(errors) == 1 and errors[0].startswith("Bad:")
