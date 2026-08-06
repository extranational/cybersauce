"""Discovery framework: link_extraction adapter, merge, thresholds."""
import httpx

from cybersauce import screen, store
from cybersauce.discovery import (
    ADAPTERS,
    DiscoveryContext,
    known_source_domains,
    known_source_urls,
)
from cybersauce.discovery.link_extraction import extract_observations
from cybersauce.models import Source
from cybersauce.workers import discover

from conftest import make_client, make_config, make_item


def seed_items(conn, items):
    keys = store.insert_raw_items(conn, items)
    screen.screen_items(conn, keys, make_config())
    return keys


def article(n, source="Feed", html=""):
    return make_item(
        n, source=source, link=f"https://{source.lower()}.example/story{n}", raw_html=html
    )


def test_registry_has_v1_adapters():
    assert {"link_extraction", "inbox"} <= set(ADAPTERS)


def test_extract_twitter_and_reddit_observations(conn):
    seed_items(
        conn,
        [
            article(1, html='see <a href="https://x.com/vxunderground/status/1">this</a>'),
            article(2, html="discussion at https://reddit.com/r/blueteamsec today"),
        ],
    )
    rows = store.select_vetted_since(conn, "")
    obs = extract_observations(rows)
    by_url = {o.url: o for o in obs}
    assert "https://x.com/vxunderground" in by_url
    assert by_url["https://x.com/vxunderground"].kind == "twitter"
    assert "https://www.reddit.com/r/blueteamsec" in by_url
    assert all(o.provenance == "link" for o in obs)


def test_vanity_self_link_suppressed(conn):
    seed_items(
        conn,
        [
            make_item(
                1,
                link="https://www.bleepingcomputer.example/story",
                raw_html="follow us at https://x.com/bleepingcomputer",
            )
        ],
    )
    # _second_level of bleepingcomputer.example is "bleepingcomputer"
    obs = extract_observations(store.select_vetted_since(conn, ""))
    assert obs == []


def test_reddit_self_link_suppressed(conn):
    seed_items(
        conn,
        [
            make_item(
                1,
                link="https://www.reddit.com/r/netsec/comments/abc123/some_post/",
                raw_html=(
                    'crosspost: <a href="https://www.reddit.com/r/netsec/comments/abc123/'
                    'some_post/">this post</a> and see https://reddit.com/r/blueteamsec too'
                ),
            )
        ],
    )
    obs = extract_observations(store.select_vetted_since(conn, ""))
    urls = {o.url for o in obs}
    assert "https://www.reddit.com/r/netsec" not in urls  # post's own subreddit
    assert "https://www.reddit.com/r/blueteamsec" in urls  # other subs still observed


def test_byline_suppression(conn):
    items = [
        article(n, source="Blog", html=f"by https://x.com/staffwriter — story {n}")
        for n in range(1, 5)
    ]
    seed_items(conn, items)
    obs = extract_observations(store.select_vetted_since(conn, ""))
    assert obs == []  # 4/4 items carry the handle: byline, not a subject


def test_twitter_skip_set(conn):
    seed_items(conn, [article(1, html="share via https://x.com/intent/tweet")])
    obs = extract_observations(store.select_vetted_since(conn, ""))
    assert obs == []


async def test_link_extraction_cursor_advances(conn):
    seed_items(conn, [article(1, html="see https://x.com/somebody here")])
    async with make_client(lambda r: httpx.Response(404)) as client:
        ctx = DiscoveryContext(
            config=make_config(), sources=[], conn=conn, client=client
        )
        first = await ADAPTERS["link_extraction"](ctx)
        assert first and ctx.scratch["cursor"]
        second = await ADAPTERS["link_extraction"](ctx)
        assert second == []  # nothing new past the cursor


def test_known_source_urls_builder():
    sources = [
        Source(name="Krebs", type="rss", url="https://krebsonsecurity.com/feed/"),
        Source(name="@gossi (X)", type="nitter", extra={"handle": "GossiTheDog"}),
        Source(name="r/netsec", type="reddit", extra={"subreddit": "netsec"}),
    ]
    urls = known_source_urls(sources)
    assert "https://krebsonsecurity.com/feed" in urls
    assert "https://x.com/gossithedog" in urls
    assert "https://www.reddit.com/r/netsec" in urls


def test_merge_and_two_sighting_threshold(conn, tmp_path, monkeypatch, capsys):
    # Two distinct articles cite the same handle -> pending; one citation -> seen
    seed_items(
        conn,
        [
            article(1, source="FeedA", html="see https://x.com/newintel"),
            article(2, source="FeedB", html="per https://x.com/newintel analysis"),
            article(3, source="FeedA", html="also https://x.com/oneoff mentioned"),
        ],
    )
    config = make_config(root=tmp_path)
    code = discover.run([], config, conn)
    assert code == 0
    cands = {r["url"]: r for r in conn.execute("SELECT * FROM candidates")}
    assert cands["https://x.com/newintel"]["status"] == "pending"
    assert cands["https://x.com/oneoff"]["status"] == "seen"
    # Evidence trail attached
    obs = store.candidate_observations(conn, cands["https://x.com/newintel"]["id"])
    assert len(obs) == 2


def test_known_sources_never_become_candidates(conn, tmp_path):
    seed_items(
        conn,
        [
            article(1, source="FeedA", html="see https://x.com/knownacct"),
            article(2, source="FeedB", html="see https://x.com/knownacct"),
        ],
    )
    sources = [Source(name="@knownacct (X)", type="nitter", extra={"handle": "knownacct"})]
    discover.run(sources, make_config(root=tmp_path), conn)
    assert conn.execute("SELECT COUNT(*) c FROM candidates").fetchone()["c"] == 0


def test_rejected_stays_rejected(conn, tmp_path):
    with conn:
        conn.execute(
            "INSERT INTO candidates (kind, handle, url, status, first_seen)"
            " VALUES ('twitter', '@spam', 'https://x.com/spam', 'rejected', '2026-07-01')"
        )
    seed_items(
        conn,
        [
            article(1, source="FeedA", html="see https://x.com/spam"),
            article(2, source="FeedB", html="see https://x.com/spam"),
        ],
    )
    discover.run([], make_config(root=tmp_path), conn)
    row = conn.execute(
        "SELECT status FROM candidates WHERE url = 'https://x.com/spam'"
    ).fetchone()
    assert row["status"] == "rejected"  # never re-proposed


def test_dry_run_persists_nothing(conn, tmp_path, capsys):
    seed_items(
        conn,
        [
            article(1, source="FeedA", html="see https://x.com/newintel"),
            article(2, source="FeedB", html="see https://x.com/newintel"),
        ],
    )
    code = discover.run([], make_config(root=tmp_path), conn, dry_run=True)
    assert code == 0
    assert "@newintel" in capsys.readouterr().out
    assert conn.execute("SELECT COUNT(*) c FROM observations").fetchone()["c"] == 0
    assert conn.execute("SELECT COUNT(*) c FROM candidates").fetchone()["c"] == 0
    assert not (tmp_path / "state" / "scratch" / "link_extraction.json").exists()


def _sight(conn, domain, stories):
    for i in range(stories):
        store.record_sightings(conn, f"fp-{domain}-{i}",
                               [(f"https://{domain}/story{i}", "result")])


def _search_config(**block):
    base = {"enabled": True, "min_stories": 2, "resolve_retry_hours": 24,
            "blocked_domains": ["github.com"]}
    base.update(block)
    return make_config(discovery={
        "link_extraction": {"enabled": False},
        "inbox": {"enabled": False},
        "search_results": base,
    })


def _ctx(conn, config, handler, sources=None, scratch=None):
    return DiscoveryContext(
        config=config, sources=sources or [], conn=conn,
        client=make_client(handler), scratch=scratch if scratch is not None else {})


FEED_PAGE = ('<link rel="alternate" type="application/rss+xml" href="/feed">')


def test_known_source_domains_uses_registrable_form():
    sources = [
        Source(name="A", type="rss", url="https://www.bleepingcomputer.com/feed"),
        Source(name="B", type="rss", url="https://news.bbc.co.uk/rss", enabled=False),
    ]
    assert known_source_domains(sources) == {"bleepingcomputer.com", "bbc.co.uk"}


def test_known_source_domains_supplements_from_published_item_links():
    # "The Hacker News" is fronted by Feedburner, so its configured url's
    # registrable domain (feedburner.com) says nothing about its real site.
    sources = [Source(name="The Hacker News", type="rss",
                       url="https://feeds.feedburner.com/TheHackersNews")]
    item_domains = {"The Hacker News": "thehackernews.com"}
    assert known_source_domains(sources, item_domains) == {
        "feedburner.com", "thehackernews.com",
    }


def test_known_source_domains_ignores_item_domains_for_unknown_sources():
    sources = [Source(name="A", type="rss", url="https://outlet.test/rss")]
    item_domains = {"Unrelated Source": "other.test"}
    assert known_source_domains(sources, item_domains) == {"outlet.test"}


async def test_below_threshold_emits_nothing(conn):
    _sight(conn, "outlet.test", 1)
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, text=FEED_PAGE)

    ctx = _ctx(conn, _search_config(), handler)
    assert await ADAPTERS["search_results"](ctx) == []
    assert calls == []


async def test_at_threshold_emits_a_resolved_feed_observation(conn):
    _sight(conn, "outlet.test", 2)
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text=FEED_PAGE))
    obs = await ADAPTERS["search_results"](ctx)
    assert len(obs) == 1
    assert obs[0].url == "https://outlet.test/feed"
    assert obs[0].kind == "rss"
    assert obs[0].provenance == "search"
    assert "covered 2 of our stories" in obs[0].evidence


async def test_blocked_domain_is_never_fetched(conn):
    _sight(conn, "github.com", 5)
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, text=FEED_PAGE)

    ctx = _ctx(conn, _search_config(), handler)
    assert await ADAPTERS["search_results"](ctx) == []
    assert calls == []


async def test_existing_source_domain_is_skipped(conn):
    _sight(conn, "outlet.test", 3)
    sources = [Source(name="A", type="rss", url="https://outlet.test/rss")]
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text=FEED_PAGE),
               sources=sources)
    assert await ADAPTERS["search_results"](ctx) == []


async def test_feedburner_fronted_source_domain_is_skipped_via_published_items(conn):
    # The configured url's registrable domain is feedburner.com, not the
    # site's own domain — only the source's actually-published items reveal
    # thehackernews.com is already covered.
    _sight(conn, "thehackernews.com", 3)
    store.insert_raw_items(conn, [
        make_item(source="The Hacker News", link="https://thehackernews.com/2026/08/x.html"),
    ])
    sources = [Source(name="The Hacker News", type="rss",
                       url="https://feeds.feedburner.com/TheHackersNews")]
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text=FEED_PAGE),
               sources=sources)
    assert await ADAPTERS["search_results"](ctx) == []


async def test_resolution_is_cached_so_a_domain_is_fetched_once(conn):
    _sight(conn, "outlet.test", 2)
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, text=FEED_PAGE)

    scratch = {}
    config = _search_config()
    assert len(await ADAPTERS["search_results"](_ctx(conn, config, handler, scratch=scratch))) == 1
    assert await ADAPTERS["search_results"](_ctx(conn, config, handler, scratch=scratch)) == []
    assert len(calls) == 1


async def test_permanent_failure_is_not_retried(conn):
    _sight(conn, "dead.test", 2)
    scratch = {}
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(404), scratch=scratch)
    assert await ADAPTERS["search_results"](ctx) == []
    assert scratch["resolved"]["dead.test"] == {"feed": None}


async def test_transient_failure_records_a_retry_deadline(conn):
    _sight(conn, "busy.test", 2)
    scratch = {}
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(429), scratch=scratch)
    assert await ADAPTERS["search_results"](ctx) == []
    assert scratch["resolved"]["busy.test"]["feed"] is None
    assert "retry_after" in scratch["resolved"]["busy.test"]


async def test_page_without_a_feed_is_permanent(conn):
    _sight(conn, "nofeed.test", 2)
    scratch = {}
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text="<p>hi</p>"),
               scratch=scratch)
    assert await ADAPTERS["search_results"](ctx) == []
    assert scratch["resolved"]["nofeed.test"] == {"feed": None}


async def test_redirect_to_blocked_domain_yields_nothing(conn):
    # sneaky.test redirects to github.com, which is on the blocklist. The
    # sighted domain must not get credit for a feed that actually lives on a
    # blocked host.
    _sight(conn, "sneaky.test", 2)
    scratch = {}

    def handler(request):
        if request.url.host == "sneaky.test":
            return httpx.Response(301, headers={"location": "https://github.com/feed"})
        return httpx.Response(200, text=FEED_PAGE)

    ctx = _ctx(conn, _search_config(), handler, scratch=scratch)
    assert await ADAPTERS["search_results"](ctx) == []
    assert scratch["resolved"]["sneaky.test"] == {"feed": None}


async def test_redirect_to_allowed_domain_uses_feed_host_as_handle(conn):
    # sneaky.test redirects to real-outlet.test, which is not blocked/known.
    # The candidate must be named after the host that will actually be
    # fetched, not the sighted domain.
    _sight(conn, "sneaky.test", 2)
    scratch = {}

    def handler(request):
        if request.url.host == "sneaky.test":
            return httpx.Response(301, headers={"location": "https://real-outlet.test/"})
        return httpx.Response(200, text=FEED_PAGE)

    ctx = _ctx(conn, _search_config(), handler, scratch=scratch)
    obs = await ADAPTERS["search_results"](ctx)
    assert len(obs) == 1
    assert obs[0].handle == "real-outlet.test"
    assert obs[0].url == "https://real-outlet.test/feed"
    assert scratch["resolved"]["sneaky.test"]["feed"] == "https://real-outlet.test/feed"


async def test_max_resolutions_per_run_caps_http_attempts(conn):
    # Three domains cross the threshold; the cap must stop resolution after
    # two HTTP attempts, leaving the third untouched for the next run.
    for domain in ["a.test", "b.test", "c.test"]:
        _sight(conn, domain, 2)
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, text=FEED_PAGE)

    scratch = {}
    config = _search_config(max_resolutions_per_run=2)
    ctx = _ctx(conn, config, handler, scratch=scratch)
    obs = await ADAPTERS["search_results"](ctx)
    assert len(calls) == 2
    assert len(obs) == 2
    assert set(scratch["resolved"]) == {"a.test", "b.test"}


async def test_dry_run_does_not_write_scratch(conn):
    _sight(conn, "outlet.test", 2)
    scratch = {}
    ctx = _ctx(conn, _search_config(), lambda r: httpx.Response(200, text=FEED_PAGE),
               scratch=scratch)
    ctx.dry_run = True
    assert len(await ADAPTERS["search_results"](ctx)) == 1
    assert scratch == {}


def test_search_provenance_reaches_pending(conn, tmp_path, monkeypatch):
    # End-to-end sibling of test_merge_and_two_sighting_threshold, for the
    # "search" provenance: the adapter applies min_stories itself, so
    # discover.py's thresholds dict promotes "search" observations at 1. This
    # is the only test that would catch that "search": 1 line being dropped —
    # everything else exercises the adapter in isolation, never through
    # screen_observations -> merge_vetted_observations -> promote_candidates.
    _sight(conn, "outlet.test", 2)
    config = make_config(
        root=tmp_path,
        discovery={
            "link_extraction": {"enabled": False},
            "inbox": {"enabled": False},
            "search_results": {
                "enabled": True, "min_stories": 2, "resolve_retry_hours": 24,
                "blocked_domains": ["github.com"],
            },
        },
    )
    monkeypatch.setattr(
        discover.fetchers, "make_client",
        lambda: make_client(lambda r: httpx.Response(200, text=FEED_PAGE)),
    )
    code = discover.run([], config, conn)
    assert code == 0
    cand = conn.execute(
        "SELECT * FROM candidates WHERE url = 'https://outlet.test/feed'"
    ).fetchone()
    assert cand is not None
    assert cand["status"] == "pending"


def test_backfill_records_sightings_and_is_idempotent(conn, monkeypatch):
    from cybersauce.discovery import backfill

    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    store.upsert_story(conn, "acme-breach", "acme-breach", [])
    calls = []

    def handler(request):
        calls.append(request.url.params.get("q"))
        return httpx.Response(200, json={"web": {"results": [
            {"url": "https://outlet.test/story", "title": "T", "description": "D"}]}})

    config = make_config(paywalled_domains=[])
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(backfill, "_client",
                        lambda: httpx.Client(transport=transport))

    assert backfill.run(conn, config, limit=10, sleep=lambda s: None) == 1
    assert calls == ["acme breach"]
    rows = conn.execute("SELECT domain, origin FROM discovery_sightings").fetchall()
    assert [(r["domain"], r["origin"]) for r in rows] == [("outlet.test", "result")]

    backfill.run(conn, config, limit=10, sleep=lambda s: None)
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 1


def test_backfill_respects_the_limit(conn, monkeypatch):
    from cybersauce.discovery import backfill

    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    for i in range(5):
        store.upsert_story(conn, f"story-{i}", f"story-{i}", [])
    calls = []

    def handler(request):
        calls.append(request.url.params.get("q"))
        return httpx.Response(200, json={"web": {"results": []}})

    monkeypatch.setattr(backfill, "_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    assert backfill.run(conn, make_config(paywalled_domains=[]), limit=2,
                        sleep=lambda s: None) == 2
    assert len(calls) == 2


def test_backfill_negative_limit_processes_nothing(conn, monkeypatch):
    # SQLite's LIMIT -1 means "no limit"; a negative value must instead be
    # clamped to zero rather than replaying the whole stories table.
    from cybersauce.discovery import backfill

    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    store.upsert_story(conn, "acme-breach", "acme-breach", [])
    calls = []

    def handler(request):
        calls.append(request.url.params.get("q"))
        return httpx.Response(200, json={"web": {"results": []}})

    monkeypatch.setattr(backfill, "_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    assert backfill.run(conn, make_config(paywalled_domains=[]), limit=-25,
                        sleep=lambda s: None) == 0
    assert calls == []


def test_backfill_limit_above_cap_is_clamped(conn, monkeypatch, capsys):
    from cybersauce.discovery import backfill

    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    captured: dict = {}
    original_recent_stories = store.recent_stories

    def spy(conn_, limit):
        captured["limit"] = limit
        return original_recent_stories(conn_, limit)

    monkeypatch.setattr(store, "recent_stories", spy)
    monkeypatch.setattr(
        backfill, "_client",
        lambda: httpx.Client(
            transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"web": {"results": []}}))
        ),
    )
    backfill.run(conn, make_config(paywalled_domains=[]), limit=backfill.MAX_BACKFILL + 100,
                sleep=lambda s: None)
    assert captured["limit"] == backfill.MAX_BACKFILL
    assert "clamped" in capsys.readouterr().out


def test_backfill_dry_run_makes_no_network_calls_and_writes_nothing(conn, monkeypatch, capsys):
    from cybersauce.discovery import backfill

    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    store.upsert_story(conn, "acme-breach", "acme-breach", [])

    def fail_if_called():
        raise AssertionError("dry run must not open an HTTP client")

    monkeypatch.setattr(backfill, "_client", fail_if_called)
    count = backfill.run(conn, make_config(paywalled_domains=[]), limit=10,
                         dry_run=True, sleep=lambda s: None)
    assert count == 1
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 0
    assert "acme breach" in capsys.readouterr().out


def test_discover_run_dry_run_backfill_makes_no_network_calls(conn, tmp_path, monkeypatch):
    # discover.run's --backfill path must honor --dry-run: no HTTP client
    # ever constructed, nothing written.
    from cybersauce.discovery import backfill

    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    store.upsert_story(conn, "acme-breach", "acme-breach", [])

    def fail_if_called():
        raise AssertionError("dry run must not open an HTTP client")

    monkeypatch.setattr(backfill, "_client", fail_if_called)
    code = discover.run([], make_config(root=tmp_path), conn, dry_run=True, backfill=10)
    assert code == 0
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 0


def test_default_blocked_matches_shipped_config(tmp_path):
    # DEFAULT_BLOCKED (the code fallback) and config.yaml's blocked_domains
    # (what actually ships) must never diverge silently.
    import shutil
    from pathlib import Path

    from cybersauce.config import load_config
    from cybersauce.discovery.search_results import DEFAULT_BLOCKED

    repo = Path(__file__).resolve().parents[1]
    shutil.copy(repo / "config.yaml", tmp_path / "config.yaml")
    config = load_config(tmp_path)
    assert config.discovery["search_results"]["blocked_domains"] == DEFAULT_BLOCKED
