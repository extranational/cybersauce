import json
from datetime import datetime, timedelta, timezone

import pytest

from cybersauce import screen, store
from cybersauce.pipeline.dedupe import item_key

from conftest import make_config, make_item


# --- item_key (formerly the seen-cache tests) --------------------------------

def test_item_key_strips_utm_and_fragment():
    a = make_item(link="https://ex.com/story?utm_source=rss&utm_medium=feed#part2")
    b = make_item(link="https://ex.com/story")
    assert item_key(a) == item_key(b)


def test_item_key_slash_and_case_variants_collide():
    a = make_item(link="https://Ex.com/Story/")
    b = make_item(link="https://ex.com/story")
    assert item_key(a) == item_key(b) == "https://ex.com/story"


def test_item_key_title_fallback():
    a = make_item(link="", title="Same Headline")
    b = make_item(link="", title="same headline  ")
    assert item_key(a) == item_key(b)
    assert item_key(a).startswith("title:")


# --- insert / promote / select ------------------------------------------------

def test_insert_is_idempotent(conn):
    items = [make_item(1), make_item(2)]
    first = store.insert_raw_items(conn, items)
    second = store.insert_raw_items(conn, items)
    assert len(first) == 2 and second == []


def test_raw_items_invisible_to_report_until_screened(conn):
    keys = store.insert_raw_items(conn, [make_item(1)])
    batch, _, _ = store.select_report_batch(conn, 48)
    assert batch == []
    screen.screen_items(conn, keys, make_config())
    batch, batch_keys, _ = store.select_report_batch(conn, 48)
    assert len(batch) == 1 and batch_keys == keys


def test_mark_reported_removes_from_batch(conn):
    keys = store.insert_raw_items(conn, [make_item(1)])
    screen.screen_items(conn, keys, make_config())
    store.mark_reported(conn, keys)
    batch, _, _ = store.select_report_batch(conn, 48)
    assert batch == []


def test_freshness_window_expires_old_pending(conn):
    keys = store.insert_raw_items(conn, [make_item(1), make_item(2)])
    screen.screen_items(conn, keys, make_config())
    # Age item 1 past the window
    old = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat()
    with conn:
        conn.execute("UPDATE items SET first_seen = ? WHERE key = ?", (old, keys[0]))
    batch, batch_keys, expired = store.select_report_batch(conn, 48)
    assert expired == 1
    assert batch_keys == [keys[1]]
    row = conn.execute(
        "SELECT disposition FROM items WHERE key = ?", (keys[0],)
    ).fetchone()
    assert row["disposition"] == "expired"


def test_dry_run_does_not_expire(conn):
    keys = store.insert_raw_items(conn, [make_item(1)])
    screen.screen_items(conn, keys, make_config())
    old = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat()
    with conn:
        conn.execute("UPDATE items SET first_seen = ?", (old,))
    _, _, expired = store.select_report_batch(conn, 48, expire=False)
    assert expired == 0
    row = conn.execute("SELECT disposition FROM items").fetchone()
    assert row["disposition"] == "pending"


def test_prune_items(conn):
    keys = store.insert_raw_items(conn, [make_item(1)])
    old = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    with conn:
        conn.execute("UPDATE items SET first_seen = ?", (old,))
    assert store.prune_items(conn, 90) == 1
    assert conn.execute("SELECT COUNT(*) c FROM items").fetchone()["c"] == 0


# --- runs ---------------------------------------------------------------------

def test_record_and_latest_run(conn):
    store.record_run(conn, "fetch", {"fetched": 10, "errors": []})
    store.record_run(conn, "fetch", {"fetched": 12, "errors": ["x: boom"]})
    store.record_run(conn, "report", {"items": 3})
    latest = store.latest_run(conn, "fetch")
    assert latest["fetched"] == 12 and latest["errors"] == ["x: boom"]
    assert "at" in latest
    assert store.latest_run(conn, "discover") is None


# --- migration ------------------------------------------------------------------

def test_migration_seen_cache_never_reposts(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "seen_cache.json").write_text(
        json.dumps(
            {
                "https://ex.com/old-story": {
                    "seen_at": "2026-07-01T00:00:00+00:00",
                    "title": "Old Story",
                    "source": "Feed",
                }
            }
        ),
        encoding="utf-8",
    )
    conn = store.connect(tmp_path)
    try:
        row = conn.execute("SELECT * FROM items").fetchone()
        assert row["key"] == "https://ex.com/old-story"
        assert row["status"] == "vetted" and row["disposition"] == "reported"
        # Re-fetching the same article must be a no-op
        new = store.insert_raw_items(conn, [make_item(link="https://ex.com/old-story")])
        assert new == []
    finally:
        conn.close()


def test_migration_discovered_json(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "discovered.json").write_text(
        json.dumps(
            {
                "https://x.com/intel": {
                    "kind": "twitter",
                    "handle": "@intel",
                    "url": "https://x.com/intel",
                    "sightings": ["https://a.example/1", "https://b.example/2"],
                    "first_seen": "2026-07-01T00:00:00+00:00",
                    "status": "pending",
                },
                "https://spam.example/feed.xml": {
                    "kind": "rss",
                    "handle": "spam.example",
                    "url": "https://spam.example/feed.xml",
                    "sightings": ["https://a.example/1"],
                    "status": "rejected",
                },
            }
        ),
        encoding="utf-8",
    )
    conn = store.connect(tmp_path)
    try:
        cands = {r["url"]: r for r in conn.execute("SELECT * FROM candidates")}
        assert cands["https://x.com/intel"]["status"] == "pending"
        assert cands["https://spam.example/feed.xml"]["status"] == "rejected"
        obs = store.candidate_observations(conn, cands["https://x.com/intel"]["id"])
        assert len(obs) == 2 and all(o["provenance"] == "link" for o in obs)
    finally:
        conn.close()


def test_migration_runs_once_only(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "seen_cache.json").write_text(
        json.dumps({"https://ex.com/a": {"seen_at": "2026-07-01T00:00:00+00:00"}}),
        encoding="utf-8",
    )
    conn = store.connect(tmp_path)
    with conn:
        conn.execute("DELETE FROM items")
    conn.close()
    conn = store.connect(tmp_path)  # existing db: no re-migration
    try:
        assert conn.execute("SELECT COUNT(*) c FROM items").fetchone()["c"] == 0
    finally:
        conn.close()


# --- inbox ------------------------------------------------------------------------

def test_inbox_drop_lifecycle(conn):
    drop_id = store.add_inbox_drop(conn, "https://newblog.example", via="cli")
    drops = store.unprocessed_drops(conn)
    assert len(drops) == 1 and drops[0]["text"] == "https://newblog.example"
    store.mark_drops_processed(conn, [drop_id])
    assert store.unprocessed_drops(conn) == []


# --- screen verdicts ----------------------------------------------------------

def test_verdict_can_be_logged_for_unstored_material(conn):
    """Enrichment material has no row, but a drop must still be visible."""
    store.insert_screen_verdict(
        conn, "enrich_material", "https://evil.example/a", "quarantined", 3.5,
        [{"name": "injection_phrase", "severity": "soft", "weight": 2.0, "excerpt": "ignore"}],
        [{"engine": "heuristics"}],
    )
    row = store.screen_verdict_for(conn, "enrich_material", "https://evil.example/a")
    assert row is not None and row["verdict"] == "quarantined"


def test_release_still_rejects_unstored_targets(conn):
    """Verdict logging is looser than promotion; promotion must stay strict or
    release() would UPDATE a table that does not exist."""
    with pytest.raises(ValueError, match="not a screened table"):
        store._release_quarantined(conn, "enrich_material", "https://evil.example/a")


def test_unknown_table_still_rejected(conn):
    with pytest.raises(ValueError, match="not a screened table"):
        store.insert_screen_verdict(conn, "nonsense", "k", "vetted", 0.0, [], [])
