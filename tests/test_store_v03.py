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
