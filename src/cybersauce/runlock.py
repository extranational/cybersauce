"""Advisory worker lock in SQLite.

The content analysis found near-simultaneous digests (1-3 minutes apart):
overlapping cron invocations racing between select_report_batch and
mark_reported. A lease row per worker name serializes them; a TTL steals
leases orphaned by a crashed run so cron never wedges permanently.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone


def acquire(conn: sqlite3.Connection, name: str, ttl_minutes: int = 30) -> bool:
    now = datetime.now(timezone.utc)
    stale_cutoff = (now - timedelta(minutes=ttl_minutes)).isoformat()
    with conn:
        # BEGIN IMMEDIATE via the connection's implicit transaction: the
        # DELETE+INSERT pair is atomic, so two racing invocations cannot
        # both see the row absent.
        conn.execute(
            "DELETE FROM locks WHERE name = ? AND acquired_at < ?",
            (name, stale_cutoff),
        )
        try:
            conn.execute(
                "INSERT INTO locks (name, acquired_at) VALUES (?, ?)",
                (name, now.isoformat()),
            )
        except sqlite3.IntegrityError:
            return False
    return True


def release(conn: sqlite3.Connection, name: str) -> None:
    with conn:
        conn.execute("DELETE FROM locks WHERE name = ?", (name,))
