"""Inbox drop parsing, resolution, and draining."""
import httpx

from cybersauce import store
from cybersauce.discovery import ADAPTERS, DiscoveryContext
from cybersauce.discovery.inbox import resolve_drop
from cybersauce.workers import discover

from conftest import make_client, make_config

PAGE_WITH_FEED = b"""<html><head>
<link rel="alternate" type="application/rss+xml" href="/feed.xml">
<link rel="me" href="https://infosec.exchange/@researcher">
<a rel="me" href="https://x.com/researcher">X</a>
</head><body>hi</body></html>"""


async def test_subreddit_shorthand():
    async with make_client(lambda r: httpx.Response(404)) as client:
        obs, warning = await resolve_drop("r/blueteamsec", client)
    assert warning is None and len(obs) == 1
    assert obs[0].kind == "reddit" and obs[0].url == "https://www.reddit.com/r/blueteamsec"
    assert obs[0].provenance == "inbox"


async def test_mastodon_handle():
    async with make_client(lambda r: httpx.Response(404)) as client:
        obs, _ = await resolve_drop("@krebs@infosec.exchange", client)
    assert obs[0].kind == "mastodon"
    assert obs[0].url == "https://infosec.exchange/@krebs"


async def test_bare_twitter_handle():
    async with make_client(lambda r: httpx.Response(404)) as client:
        obs, _ = await resolve_drop("@GossiTheDog", client)
    assert obs[0].kind == "twitter" and obs[0].url == "https://x.com/GossiTheDog"


async def test_platform_urls():
    async with make_client(lambda r: httpx.Response(404)) as client:
        tw, _ = await resolve_drop("https://x.com/vxunderground", client)
        rd, _ = await resolve_drop("https://www.reddit.com/r/netsec", client)
    assert tw[0].kind == "twitter" and rd[0].kind == "reddit"


async def test_direct_feed_url_skips_fetch():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(404)

    async with make_client(handler) as client:
        obs, warning = await resolve_drop("https://blog.example/feed/", client)
    assert calls == [] and warning is None
    assert obs[0].kind == "rss" and obs[0].url == "https://blog.example/feed/"


async def test_bare_domain_autodiscovery_and_rel_me():
    async with make_client(lambda r: httpx.Response(200, content=PAGE_WITH_FEED)) as client:
        obs, warning = await resolve_drop("newblog.example", client)
    assert warning is None
    kinds = {o.kind: o for o in obs}
    assert kinds["rss"].url == "https://newblog.example/feed.xml"  # href absolutized
    assert kinds["mastodon"].handle == "@researcher@infosec.exchange"
    assert kinds["twitter"].url == "https://x.com/researcher"


async def test_unresolvable_page_warns():
    async with make_client(
        lambda r: httpx.Response(200, content=b"<html><body>nothing</body></html>")
    ) as client:
        obs, warning = await resolve_drop("https://empty.example", client)
    assert obs == [] and "no feed or profile found" in warning


async def test_fetch_failure_warns():
    async with make_client(lambda r: httpx.Response(500)) as client:
        obs, warning = await resolve_drop("https://down.example", client)
    assert obs == [] and "fetch failed" in warning


async def test_garbage_drop_warns():
    async with make_client(lambda r: httpx.Response(404)) as client:
        obs, warning = await resolve_drop("what even is this ???", client)
    assert obs == [] and "could not parse" in warning


async def test_adapter_drains_and_marks_processed(conn):
    store.add_inbox_drop(conn, "r/blueteamsec")
    store.add_inbox_drop(conn, "@intel@infosec.exchange")
    async with make_client(lambda r: httpx.Response(404)) as client:
        ctx = DiscoveryContext(
            config=make_config(), sources=[], conn=conn, client=client
        )
        obs = await ADAPTERS["inbox"](ctx)
    assert len(obs) == 2
    assert store.unprocessed_drops(conn) == []


async def test_dry_run_leaves_drops_unprocessed(conn):
    store.add_inbox_drop(conn, "r/blueteamsec")
    async with make_client(lambda r: httpx.Response(404)) as client:
        ctx = DiscoveryContext(
            config=make_config(), sources=[], conn=conn, client=client, dry_run=True
        )
        obs = await ADAPTERS["inbox"](ctx)
    assert len(obs) == 1
    assert len(store.unprocessed_drops(conn)) == 1


def test_inbox_candidate_promotes_immediately(conn, tmp_path, monkeypatch):
    """Inbox provenance is user-vouched: one drop -> pending, no 2-sighting wait."""
    store.add_inbox_drop(conn, "r/blueteamsec")

    async def fake_run_adapters(sources, config, db, dry_run):
        from cybersauce.discovery.inbox import run as inbox_run

        async with make_client(lambda r: httpx.Response(404)) as client:
            ctx = DiscoveryContext(
                config=config, sources=sources, conn=db, client=client, dry_run=dry_run
            )
            return {"inbox": await inbox_run(ctx)}, {"inbox": ctx}, []

    monkeypatch.setattr(discover, "_run_adapters", fake_run_adapters)
    code = discover.run([], make_config(root=tmp_path), conn)
    assert code == 0
    row = conn.execute("SELECT * FROM candidates").fetchone()
    assert row["status"] == "pending" and row["handle"] == "r/blueteamsec"


def test_feed_links_absolutizes_and_dedupes():
    from bs4 import BeautifulSoup
    from cybersauce.discovery.feeds import feed_links

    html = """
      <link rel="alternate" type="application/rss+xml" href="/feed">
      <link rel="alternate" type="application/rss+xml" href="/feed">
      <link rel="alternate" type="application/atom+xml" href="https://o.test/atom">
      <link rel="alternate" type="text/html" href="/not-a-feed">
    """
    soup = BeautifulSoup(html, "html.parser")
    assert feed_links(soup, "https://o.test/blog/post") == [
        "https://o.test/feed", "https://o.test/atom",
    ]
