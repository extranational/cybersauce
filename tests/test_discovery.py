"""Discovery framework: link_extraction adapter, merge, thresholds."""
import httpx

from cybersauce import screen, store
from cybersauce.discovery import (
    ADAPTERS,
    DiscoveryContext,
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
