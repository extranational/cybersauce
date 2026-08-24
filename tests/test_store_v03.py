"""Store additions for v0.3: triage columns, stories, kv, cve_cache, noise rates."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from cybersauce import store
from cybersauce.models import Item


@pytest.fixture
def conn(tmp_path):
    c = store.connect(tmp_path)
    yield c
    c.close()


def _insert_vetted(conn, key_suffix, source="Feed", kind=None, first_seen=None):
    item = Item(source=source, title=f"t{key_suffix}", link=f"https://x.test/{key_suffix}",
                summary="s", raw_html="", published=None)
    [key] = store.insert_raw_items(conn, [item])
    with conn:
        conn.execute("UPDATE items SET status='vetted' WHERE key=?", (key,))
        if kind is not None:
            conn.execute("UPDATE items SET kind=? WHERE key=?", (kind, key))
        if first_seen is not None:
            conn.execute("UPDATE items SET first_seen=? WHERE key=?", (first_seen, key))
    return key


def test_set_triage_and_untriaged(conn):
    k1 = _insert_vetted(conn, "a")
    k2 = _insert_vetted(conn, "b")
    store.set_triage(conn, k1, 8, ["CVE-2026-1111"], "ivanti-epmm", "exploit-activity", "{}")
    assert store.untriaged_keys(conn, [k1, k2]) == [k2]
    row = conn.execute("SELECT * FROM items WHERE key=?", (k1,)).fetchone()
    assert row["impact"] == 8
    assert json.loads(row["cve_ids"]) == ["CVE-2026-1111"]
    assert row["cluster"] == "ivanti-epmm"


def test_set_disposition(conn):
    k = _insert_vetted(conn, "a")
    store.set_disposition(conn, [k], "low_impact")
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "low_impact"


def test_select_report_rows_matches_batch(conn):
    _insert_vetted(conn, "a")
    rows, expired = store.select_report_rows(conn, 48)
    items, keys, expired2 = store.select_report_batch(conn, 48)
    assert [r["key"] for r in rows] == keys
    assert expired == expired2 == 0


def test_story_upsert_index_prune(conn):
    store.upsert_story(conn, "fp1", "Ivanti EPMM zero-days", ["CVE-2026-1111"])
    store.upsert_story(conn, "fp1", "Ivanti EPMM zero-days", ["CVE-2026-1111"])
    [row] = store.story_index(conn)
    assert row["report_count"] == 2
    old = (datetime.now(timezone.utc) - timedelta(days=9)).isoformat()
    with conn:
        conn.execute("UPDATE stories SET last_updated=? WHERE fingerprint='fp1'", (old,))
    assert store.prune_stories(conn, 7) == 1
    assert store.story_index(conn) == []


def test_record_story_links_normalizes_and_dedupes(conn):
    """Ledger identity is dedupe.item_key's, not a second normalizer: case,
    fragment, and trailing slash collapse."""
    store.record_story_links(conn, "fp-1", [
        ("https://Outlet.test/Story/#top", "coverage"),
        ("https://outlet.test/story", "coverage"),
    ])
    assert store.published_urls(conn) == {"https://outlet.test/story"}


def test_record_story_links_strips_tracking_params(conn):
    store.record_story_links(conn, "fp-1", [
        ("https://outlet.test/story?utm_source=rss", "coverage")])
    assert store.published_urls(conn) == {"https://outlet.test/story"}


def test_published_urls_spans_stories(conn):
    store.record_story_links(conn, "fp-1", [("https://a.test/1", "coverage")])
    store.record_story_links(conn, "fp-2", [("https://b.test/2", "original")])
    assert store.published_urls(conn) == {"https://a.test/1", "https://b.test/2"}


def test_story_has_source_only_for_original_role(conn):
    store.record_story_links(conn, "fp-1", [("https://a.test/1", "coverage")])
    assert store.story_has_source(conn, "fp-1") is False
    store.record_story_links(conn, "fp-1", [("https://vendor.test/adv", "original")])
    assert store.story_has_source(conn, "fp-1") is True


def test_record_story_links_is_idempotent(conn):
    for _ in range(3):
        store.record_story_links(conn, "fp-1", [("https://a.test/1", "coverage")])
    rows = conn.execute("SELECT COUNT(*) c FROM story_links").fetchone()
    assert rows["c"] == 1


def test_prune_story_links_drops_old_rows(conn):
    store.record_story_links(conn, "fp-1", [("https://a.test/1", "coverage")])
    conn.execute("UPDATE story_links SET first_published = '2020-01-01T00:00:00+00:00'")
    conn.commit()
    assert store.prune_story_links(conn, 7) == 1
    assert store.published_urls(conn) == set()


def test_kv_roundtrip(conn):
    assert store.kv_get(conn, "last_roundup_date") is None
    store.kv_set(conn, "last_roundup_date", "2026-07-17")
    store.kv_set(conn, "last_roundup_date", "2026-07-18")
    assert store.kv_get(conn, "last_roundup_date") == "2026-07-18"


def test_cve_cache_roundtrip(conn):
    assert store.cve_cache_get(conn, "CVE-2026-1111") is None
    store.cve_cache_put(conn, "CVE-2026-1111", 9.8, "Ivanti", "EPMM")
    row = store.cve_cache_get(conn, "CVE-2026-1111")
    assert row["cvss"] == 9.8 and row["vendor"] == "Ivanti"


def test_source_noise_rates(conn):
    _insert_vetted(conn, "a", source="Good", kind="research")
    _insert_vetted(conn, "b", source="Bad", kind="noise")
    _insert_vetted(conn, "c", source="Bad", kind="noise")
    rates = {r["source"]: (r["total"], r["noise"]) for r in store.source_noise_rates(conn)}
    assert rates["Bad"] == (2, 2)
    assert rates["Good"] == (1, 0)


def test_migration_adds_columns_to_existing_db(tmp_path):
    # A db created before v0.3 (simulate by dropping the new columns' presence
    # via a fresh connect — connect() itself must be idempotent and re-runnable)
    c1 = store.connect(tmp_path)
    c1.close()
    c2 = store.connect(tmp_path)
    cols = {r["name"] for r in c2.execute("PRAGMA table_info(items)")}
    assert {"impact", "cve_ids", "cluster", "kind", "triage_json"} <= cols
    c2.close()


def test_record_sightings_dedupes_per_story_and_url(conn):
    store.record_sightings(conn, "fp-1", [
        ("https://outlet.test/a?utm_source=x", "result"),
        ("https://outlet.test/a", "result"),
    ])
    rows = conn.execute("SELECT * FROM discovery_sightings").fetchall()
    assert len(rows) == 1
    assert rows[0]["domain"] == "outlet.test"


def test_record_sightings_derives_registrable_domain(conn):
    store.record_sightings(conn, "fp-1", [("https://news.bbc.co.uk/story", "citation")])
    row = conn.execute("SELECT domain, origin FROM discovery_sightings").fetchone()
    assert row["domain"] == "bbc.co.uk"
    assert row["origin"] == "citation"


def test_domain_counts_count_distinct_stories_not_rows(conn):
    """Three URLs from one story is one story, not three."""
    for path in ("a", "b", "c"):
        store.record_sightings(conn, "fp-1", [(f"https://outlet.test/{path}", "result")])
    assert store.domain_sighting_counts(conn, 2) == []
    store.record_sightings(conn, "fp-2", [("https://outlet.test/d", "result")])
    rows = store.domain_sighting_counts(conn, 2)
    assert [(r["domain"], r["stories"]) for r in rows] == [("outlet.test", 2)]


def test_domain_counts_returns_a_sample_fingerprint(conn):
    store.record_sightings(conn, "fp-alpha", [("https://outlet.test/a", "result")])
    store.record_sightings(conn, "fp-beta", [("https://outlet.test/b", "result")])
    row = store.domain_sighting_counts(conn, 2)[0]
    assert row["sample_fingerprint"] in {"fp-alpha", "fp-beta"}


def test_record_sightings_skips_urls_without_a_host(conn):
    store.record_sightings(conn, "fp-1", [("", "result"), ("not-a-url", "result")])
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 0


def test_sightings_host_index_maps_registrable_host_to_fingerprint(conn):
    store.record_sightings(conn, "fp-1", [("https://openai.com/index/x", "result")])
    store.record_sightings(conn, "fp-2", [("https://wired.com/story", "citation")])
    index = store.sightings_host_index(conn)
    assert index["openai.com"] == "fp-1"
    assert index["wired.com"] == "fp-2"


def test_sightings_host_index_is_deterministic_last_writer_by_observed_at(conn):
    """A host cited by two stories resolves to the most recently observed one,
    deterministically — the index is a corroborating hint, not authoritative."""
    store.record_sightings(conn, "fp-old", [("https://shared.test/a", "result")])
    conn.execute(
        "UPDATE discovery_sightings SET observed_at = '2026-08-01T00:00:00+00:00'"
        " WHERE fingerprint = 'fp-old'")
    store.record_sightings(conn, "fp-new", [("https://shared.test/b", "result")])
    conn.execute(
        "UPDATE discovery_sightings SET observed_at = '2026-08-20T00:00:00+00:00'"
        " WHERE fingerprint = 'fp-new'")
    conn.commit()
    assert store.sightings_host_index(conn)["shared.test"] == "fp-new"


def test_sightings_host_index_empty(conn):
    assert store.sightings_host_index(conn) == {}


def test_prune_sightings_respects_retention(conn):
    store.record_sightings(conn, "fp-1", [("https://outlet.test/a", "result")])
    conn.execute("UPDATE discovery_sightings SET observed_at = '2020-01-01T00:00:00+00:00'")
    conn.commit()
    assert store.prune_sightings(conn, 90) == 1
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 0


def _insert_item(conn, source, link):
    item = Item(source=source, title="t", link=link, summary="s", raw_html="", published=None)
    store.insert_raw_items(conn, [item])


def test_source_link_domains_derives_registrable_domain_per_source(conn):
    _insert_item(conn, "The Hacker News", "https://thehackernews.com/2026/08/story.html")
    _insert_item(conn, "The Hacker News", "https://thehackernews.com/2026/08/other.html")
    assert store.source_link_domains(conn) == {"The Hacker News": "thehackernews.com"}


def test_source_link_domains_skips_sources_with_no_link(conn):
    _insert_item(conn, "Empty Feed", "")
    assert store.source_link_domains(conn) == {}
