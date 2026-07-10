from cybersauce.models import Item
from cybersauce.pipeline.discovery import (
    apply_verdicts,
    extract_candidates,
    update_sightings,
)


def make_item(link, raw_html, source="Feed A", title="Story"):
    return Item(source=source, title=title, link=link, summary="", raw_html=raw_html, published=None)


def test_extracts_twitter_and_reddit():
    item = make_item(
        "https://news.example/a",
        'See <a href="https://x.com/vxunderground/status/123">this</a> and '
        '<a href="https://www.reddit.com/r/netsec">r/netsec</a>',
    )
    cands = {c.url: c for c in extract_candidates([item])}
    assert cands["https://x.com/vxunderground"].kind == "twitter"
    assert cands["https://x.com/vxunderground"].handle == "@vxunderground"
    assert cands["https://www.reddit.com/r/netsec"].kind == "reddit"


def test_twitter_skip_and_vanity_suppressed():
    items = [
        make_item("https://news.example/a", 'href="https://x.com/intent/tweet"'),
        # bleepingcomputer.com article linking @BleepingComputer = vanity self-link
        make_item(
            "https://www.bleepingcomputer.com/news/x",
            'href="https://x.com/BleepingComputer"',
        ),
    ]
    assert extract_candidates(items) == []


def test_byline_suppression():
    # @reporter appears in 3 of 4 items from one source: byline, drop it.
    items = [
        make_item(f"https://news.example/{i}", 'By <a href="https://x.com/reporter">@reporter</a>')
        for i in range(3)
    ] + [make_item("https://news.example/3", "no links here")]
    assert extract_candidates(items) == []
    # But the same handle from ONE item of a source is kept
    one = [make_item("https://news.example/solo", 'href="https://x.com/reporter"')]
    assert len(extract_candidates(one)) == 1


def test_rss_candidates_from_feed_links():
    item = make_item(
        "https://news.example/a",
        '<link rel="alternate" type="application/rss+xml" href="https://cool.blog/feed/">'
        '<a href="https://other.site/updates.rss">subscribe</a>',
    )
    cands = {c.url: c for c in extract_candidates([item])}
    assert "https://cool.blog/feed/" in cands
    assert cands["https://cool.blog/feed/"].kind == "rss"
    assert "https://other.site/updates.rss" in cands


def test_two_sighting_threshold():
    state: dict = {}
    one = [
        make_item("https://news.example/article1", 'href="https://x.com/newintel"'),
    ]
    pending = update_sightings(extract_candidates(one), state, known_urls=set())
    assert pending == []  # single sighting: tracked but not proposed
    assert state["https://x.com/newintel"]["status"] == "seen"

    two = [
        make_item("https://other.example/article2", 'href="https://x.com/newintel"'),
    ]
    pending = update_sightings(extract_candidates(two), state, known_urls=set())
    assert [c.handle for c in pending] == ["@newintel"]
    assert state["https://x.com/newintel"]["status"] == "pending"

    # Repeat sighting of the SAME article does not double-count
    pending = update_sightings(extract_candidates(two), state, known_urls=set())
    assert len(state["https://x.com/newintel"]["sightings"]) == 2


def test_known_urls_never_proposed():
    state: dict = {}
    items = [
        make_item(f"https://s{i}.example/a", 'href="https://www.reddit.com/r/netsec"')
        for i in range(3)
    ]
    pending = update_sightings(
        extract_candidates(items), state, known_urls={"https://www.reddit.com/r/netsec"}
    )
    assert pending == [] and state == {}


def test_verdict_application_and_rejected_stays_rejected():
    state = {
        "https://x.com/goodintel": {
            "kind": "twitter", "handle": "@goodintel", "url": "https://x.com/goodintel",
            "sightings": ["a", "b"], "first_seen": "t", "status": "pending",
        },
        "https://www.reddit.com/r/blueteamsec": {
            "kind": "reddit", "handle": "r/blueteamsec",
            "url": "https://www.reddit.com/r/blueteamsec",
            "sightings": ["a", "b"], "first_seen": "t", "status": "pending",
        },
    }
    log = apply_verdicts(
        [
            {"url": "https://x.com/goodintel", "verdict": "accept", "reason": "known researcher"},
            {"url": "https://www.reddit.com/r/blueteamsec", "verdict": "reject", "reason": "too broad"},
            {"url": "https://x.com/unknown", "verdict": "accept"},  # not pending: ignored
        ],
        state,
        nitter_enabled=False,
    )
    assert len(log) == 2
    accepted = state["https://x.com/goodintel"]
    assert accepted["status"] == "accepted"
    assert accepted["source"] == {
        "name": "@goodintel (X)", "type": "nitter", "handle": "goodintel",
        "enabled": False, "discovered": True,
    }
    assert state["https://www.reddit.com/r/blueteamsec"]["status"] == "rejected"

    # A rejected candidate is never re-proposed by later sightings
    items = [
        make_item(f"https://s{i}.example/a", 'href="https://www.reddit.com/r/blueteamsec"')
        for i in range(3)
    ]
    pending = update_sightings(extract_candidates(items), state, known_urls=set())
    assert pending == []
    assert state["https://www.reddit.com/r/blueteamsec"]["status"] == "rejected"


def test_accepted_reddit_source_record():
    state = {
        "https://www.reddit.com/r/blueteamsec": {
            "kind": "reddit", "handle": "r/blueteamsec",
            "url": "https://www.reddit.com/r/blueteamsec",
            "sightings": ["a", "b"], "first_seen": "t", "status": "pending",
        }
    }
    apply_verdicts(
        [{"url": "https://www.reddit.com/r/blueteamsec", "verdict": "accept"}],
        state,
        nitter_enabled=False,
    )
    src = state["https://www.reddit.com/r/blueteamsec"]["source"]
    assert src["type"] == "reddit" and src["subreddit"] == "blueteamsec" and src["enabled"]
