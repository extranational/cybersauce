"""Advisory worker lock: overlapping cron invocations must not double-publish."""
from datetime import datetime, timedelta, timezone

import pytest

from cybersauce import runlock, store


@pytest.fixture
def conn(tmp_path):
    c = store.connect(tmp_path)
    yield c
    c.close()


def test_acquire_then_blocked_then_release(conn):
    assert runlock.acquire(conn, "report") is True
    assert runlock.acquire(conn, "report") is False
    runlock.release(conn, "report")
    assert runlock.acquire(conn, "report") is True


def test_stale_lock_is_stolen(conn):
    assert runlock.acquire(conn, "report") is True
    stale = (datetime.now(timezone.utc) - timedelta(minutes=45)).isoformat()
    with conn:
        conn.execute("UPDATE locks SET acquired_at=? WHERE name='report'", (stale,))
    assert runlock.acquire(conn, "report", ttl_minutes=30) is True


def test_locks_are_per_name(conn):
    assert runlock.acquire(conn, "report") is True
    assert runlock.acquire(conn, "curate") is True
