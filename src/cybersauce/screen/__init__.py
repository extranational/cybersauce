"""The security screen: the sole path from raw to vetted state.

Every piece of untrusted input — fetched items, discovery observations,
inbox-derived observations, candidate history — passes through here before
any consumer (report, discover merge, curate) can see it. The internal
screening design is deferred; this stub promotes everything. The seams are
what matter now: these entry points are the only callers of the store's
module-private promote functions, so replacing the stub with real screening
touches nothing outside this package.
"""
from __future__ import annotations

import sqlite3

from cybersauce import store

VETTED = "vetted"
QUARANTINED = "quarantined"


def screen_items(conn: sqlite3.Connection, keys: list[str]) -> list[str]:
    """Screen freshly fetched items; returns the keys promoted to vetted.
    Stub: promotes everything."""
    store._promote_items(conn, keys, VETTED)
    return keys


def screen_observations(conn: sqlite3.Connection, ids: list[int]) -> list[int]:
    """Screen discovery/inbox observations (Screen(Sources)/Screen(Inbox)).
    Never chains into report. Stub: promotes everything."""
    store._promote_observations(conn, ids, VETTED)
    return ids


def screen_candidate_items(conn: sqlite3.Connection, ids: list[int]) -> list[int]:
    """Screen a candidate's fetched history before curation metrics or
    prompts see it. Stub: promotes everything."""
    store._promote_candidate_items(conn, ids, VETTED)
    return ids
