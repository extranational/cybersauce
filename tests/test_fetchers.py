import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from cybersauce import fetchers
from cybersauce.fetchers import FETCHERS, fetch_all, reddit, rss, wordpress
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
    assert set(FETCHERS) == {
        "rss",
        "mastodon",
        "reddit",
        "nitter",
        "tenable_connect",
        "kev",
        "infratrust",
        "wordpress",
    }


async def test_rss_parses_real_feed():
    requests: list = []
    src = Source(name="Example News", type="rss", url="https://news.example/feed/")
    async with make_client(serve_fixture("feed.rss.xml", requests)) as client:
        items = await FETCHERS["rss"](src, make_config(), client)
    assert items and len(items) <= rss.MAX_ENTRIES
    assert all(i.source == "Example News" for i in items)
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
        name="@analyst@infosec.example",
        type="mastodon",
        url="https://infosec.example/@analyst",
    )
    async with make_client(serve_fixture("mastodon_handle.rss.xml", requests)) as client:
        items = await FETCHERS["mastodon"](src, make_config(), client)
    assert str(requests[0].url) == "https://infosec.example/@analyst.rss"
    assert items and items[0].source == "@analyst@infosec.example"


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
    body = (FIXTURES / "feed.rss.xml").read_bytes()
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


def _infratrust_source(**extra) -> Source:
    return Source(
        name="InfraTrust Advisories",
        type="infratrust",
        url="https://infra-trust.org",
        extra=extra,
    )


def _advisory(number: str, days_ago: int) -> dict:
    """A row dated relative to now, so window tests don't rot over time."""
    published = (datetime.now(timezone.utc) - timedelta(days=days_ago)).date().isoformat()
    return {
        "vendor_id": "dell",
        "advisory_number": number,
        "title": f"Advisory {number}",
        "advisory_url": f"https://www.dell.com/support/kbdoc/{number}",
        "vendor_severity": None,
        "cvss_severity": "High",
        "max_cvss": 8.0,
        "epss": None,
        "cve_count": 1,
        "published": published,
        "last_modified": published,
        "exploited_in": None,
    }


def serve_advisories(rows: list[dict], requests: list | None = None):
    body = json.dumps(rows).encode()

    def handler(request: httpx.Request) -> httpx.Response:
        if requests is not None:
            requests.append(request)
        return httpx.Response(200, content=body)

    return handler


async def test_infratrust_without_override_uses_config_lookback_hours():
    """Baseline for the override tests: a 6h window can't reach a 3-day-old
    advisory, which is exactly the backfill gap lookback_days closes."""
    async with make_client(serve_advisories([_advisory("RECENT", 3)])) as client:
        items = await FETCHERS["infratrust"](
            _infratrust_source(), make_config(lookback_hours=6), client
        )
    assert items == []


async def test_infratrust_lookback_days_widens_the_window():
    rows = [_advisory("RECENT", 3), _advisory("STALE", 30)]
    async with make_client(serve_advisories(rows)) as client:
        items = await FETCHERS["infratrust"](
            _infratrust_source(lookback_days=7), make_config(lookback_hours=6), client
        )
    assert [i.title for i in items] == ["Advisory RECENT"]


async def test_infratrust_lookback_days_overrides_config_in_the_query():
    requests: list = []
    async with make_client(serve_advisories([], requests)) as client:
        await FETCHERS["infratrust"](
            _infratrust_source(lookback_days=7), make_config(lookback_hours=6), client
        )
    expected_from = (datetime.now(timezone.utc) - timedelta(days=7)).date().isoformat()
    assert dict(requests[0].url.params)["published_from"] == expected_from


@pytest.mark.parametrize("bad", ["seven", 0, -1, 1.5, None])
async def test_infratrust_rejects_invalid_lookback_days(bad):
    """A typo'd override must fail loudly — Source.extra is unvalidated YAML,
    and silently falling back would quietly reopen the backfill gap."""
    src = Source(
        name="InfraTrust Advisories",
        type="infratrust",
        url="https://infra-trust.org",
        extra={"lookback_days": bad},
    )
    async with make_client(serve_advisories([])) as client:
        with pytest.raises(ValueError, match="lookback_days must be a positive integer"):
            await FETCHERS["infratrust"](src, make_config(), client)


async def test_infratrust_queries_advisories_with_lookback_window():
    requests: list = []
    async with make_client(serve_fixture("infratrust_advisories.json", requests)) as client:
        await FETCHERS["infratrust"](_infratrust_source(), make_config(lookback_hours=72), client)
    url = requests[0].url
    assert url.host == "infra-trust.org" and url.path == "/api/advisories"
    # published_from is date-granular: the API has no hour precision.
    expected_from = (datetime.now(timezone.utc) - timedelta(hours=72)).date().isoformat()
    assert dict(url.params) == {
        "published_from": expected_from,
        "sort_by": "published",
        "order": "desc",
        "limit": "200",  # API rejects anything above 200
    }
    assert requests[0].headers["User-Agent"] == fetchers.UA


async def test_infratrust_maps_advisory_fields():
    async with make_client(serve_fixture("infratrust_advisories.json")) as client:
        items = await FETCHERS["infratrust"](_infratrust_source(), make_config(), client)
    by_title = {i.title: i for i in items}
    sonicwall = by_title["SonicWall SMA1000 Series Appliances Affected By Multiple Vulnerabilities"]
    assert sonicwall.source == "InfraTrust Advisories"
    # Links point at the vendor's own advisory, not an infra-trust detail page.
    assert sonicwall.link == "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0008"
    assert sonicwall.published == datetime(2026, 7, 14, tzinfo=timezone.utc)
    assert "SNWLID-2026-0008" in sonicwall.summary
    assert "Critical" in sonicwall.summary and "10.0" in sonicwall.summary
    assert "2 CVEs" in sonicwall.summary
    assert "KEV" in sonicwall.summary
    assert sonicwall.raw_html == ""  # JSON API, no markup to screen


async def test_infratrust_summary_omits_null_metrics():
    async with make_client(serve_fixture("infratrust_advisories.json")) as client:
        items = await FETCHERS["infratrust"](_infratrust_source(), make_config(), client)
    extreme = next(i for i in items if i.summary.startswith("Extreme Networks"))
    assert "8.7" in extreme.summary and "1 CVE" in extreme.summary
    assert "EPSS" not in extreme.summary  # epss was null
    assert "exploited" not in extreme.summary.lower()  # exploited_in was null
    assert "None" not in extreme.summary


async def test_infratrust_drops_advisories_older_than_lookback():
    """Cutoff compares dates, not instants — an advisory published today must
    survive a 3h lookback despite parsing to midnight UTC."""
    three_years = 24 * 365 * 3
    async with make_client(serve_fixture("infratrust_advisories.json")) as client:
        items = await FETCHERS["infratrust"](
            _infratrust_source(), make_config(lookback_hours=three_years), client
        )
    numbers = [i.summary.split()[0] for i in items]
    assert "PAN-SA-2020-0001" not in " ".join(i.summary for i in items)
    assert len(items) == 3 and numbers  # two 2026 advisories + the undated one


async def test_infratrust_keeps_undated_advisories():
    async with make_client(serve_fixture("infratrust_advisories.json")) as client:
        items = await FETCHERS["infratrust"](
            _infratrust_source(), make_config(lookback_hours=72), client
        )
    assert [i.published for i in items] == [None]


async def test_infratrust_http_error_raises():
    async with make_client(lambda r: httpx.Response(500)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await FETCHERS["infratrust"](_infratrust_source(), make_config(), client)


async def test_infratrust_unexpected_payload_raises():
    """A 200 that isn't the advisory list must surface as a source error, not
    an empty-but-healthy fetch."""
    async with make_client(lambda r: httpx.Response(200, json={"detail": "nope"})) as client:
        with pytest.raises(ValueError, match="expected a list of advisories"):
            await FETCHERS["infratrust"](_infratrust_source(), make_config(), client)


def _wordpress_source() -> Source:
    return Source(
        name="Example News",
        type="wordpress",
        url="https://news.example",
    )


async def test_wordpress_queries_the_rest_endpoint():
    requests: list = []
    async with make_client(serve_fixture("wordpress_posts.json", requests)) as client:
        await FETCHERS["wordpress"](_wordpress_source(), make_config(lookback_hours=6), client)
    url = requests[0].url
    assert url.host == "news.example" and url.path == wordpress.REST_PATH
    params = dict(url.params)
    assert params["orderby"] == "date" and params["order"] == "desc"
    assert params["per_page"] == str(wordpress.MAX_ENTRIES)
    assert params["_fields"] == wordpress.FIELDS
    assert requests[0].headers["User-Agent"] == fetchers.UA


async def test_wordpress_widens_the_server_filter_for_site_timezone():
    """`after` matches post_date in the site's own timezone while we cut on UTC
    date_gmt, so the server filter must never be the tighter of the two."""
    requests: list = []
    async with make_client(serve_fixture("wordpress_posts.json", requests)) as client:
        await FETCHERS["wordpress"](_wordpress_source(), make_config(lookback_hours=6), client)
    after = datetime.fromisoformat(dict(requests[0].url.params)["after"])
    assert after.tzinfo is None  # WP rejects an offset here
    expected = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
        hours=6 + wordpress.MAX_TZ_OFFSET_HOURS
    )
    assert abs((after - expected).total_seconds()) < 60


async def test_wordpress_maps_post_fields():
    async with make_client(serve_fixture("wordpress_posts.json")) as client:
        items = await FETCHERS["wordpress"](_wordpress_source(), make_config(), client)
    build = next(i for i in items if i.title.startswith("Build Server"))
    assert build.source == "Example News"
    assert build.link == "https://news.example/build-server-exploit-chain/"
    assert build.published == datetime(2026, 7, 25, 17, 20, 48, tzinfo=timezone.utc)
    assert build.summary.startswith("A newly disclosed exploit chain in a self-hosted build server")
    assert "<" not in build.summary  # HTML stripped
    assert build.raw_html.startswith("<p>")  # markup kept for the screen
    assert all(len(i.summary) <= wordpress.SUMMARY_CHARS for i in items)


async def test_wordpress_decodes_entities_in_rendered_fields():
    """title/excerpt are HTML fragments even when they read as plain text."""
    async with make_client(serve_fixture("wordpress_posts.json")) as client:
        items = await FETCHERS["wordpress"](_wordpress_source(), make_config(), client)
    ztna = next(i for i in items if "ZTNA" in i.title)
    assert "&#8217;" not in ztna.summary and "aren’t" in ztna.summary
    assert "[…]" in ztna.summary  # &hellip; decoded


async def test_wordpress_drops_posts_older_than_lookback():
    async with make_client(serve_fixture("wordpress_posts.json")) as client:
        items = await FETCHERS["wordpress"](
            _wordpress_source(), make_config(lookback_hours=24 * 365 * 3), client
        )
    assert "A Stale Post From 2020" not in [i.title for i in items]
    assert len(items) == 4  # three 2026 posts + the undated one


async def test_wordpress_keeps_undated_posts():
    """A null date_gmt must not silently drop the post; dedupe stops repeats."""
    async with make_client(serve_fixture("wordpress_posts.json")) as client:
        items = await FETCHERS["wordpress"](
            _wordpress_source(), make_config(lookback_hours=24 * 365 * 3), client
        )
    undated = next(i for i in items if i.published is None)
    assert undated.title == "An Undated Post"


async def test_wordpress_http_error_raises():
    async with make_client(lambda r: httpx.Response(500)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await FETCHERS["wordpress"](_wordpress_source(), make_config(), client)


async def test_wordpress_unexpected_payload_raises():
    """WP error bodies are objects, not arrays — surface that as a source error
    rather than an empty-but-healthy fetch."""
    async with make_client(
        lambda r: httpx.Response(200, json={"code": "rest_no_route"})
    ) as client:
        with pytest.raises(ValueError, match="expected a list of posts"):
            await FETCHERS["wordpress"](_wordpress_source(), make_config(), client)


async def test_fetch_all_collects_errors_and_skips():
    body = (FIXTURES / "feed.rss.xml").read_bytes()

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


async def test_fetch_all_names_errors_that_carry_no_message():
    """httpx timeouts stringify to an empty message; the error line must still
    say what went wrong instead of ending at the source name."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("", request=request)

    sources = [Source(name="Slow", type="rss", url="https://slow.example/feed")]
    async with make_client(handler) as client:
        _, errors = await fetch_all(sources, make_config(), client)
    assert errors == ["Slow: ReadTimeout"]


async def test_fetch_all_serializes_same_host():
    """Two sources on one host must never overlap in flight."""
    import asyncio

    body = (FIXTURES / "feed.rss.xml").read_bytes()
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
