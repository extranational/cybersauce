"""Cross-run story memory: fingerprints published clusters so later coverage
of the same story is suppressed (or promoted to an UPDATE)."""
from __future__ import annotations

import re
import sqlite3

from cybersauce import store
from cybersauce.pipeline.triage import Cluster

_NORM_RE = re.compile(r"[^a-z0-9]+")


def fingerprint(label: str, cve_ids: list[str]) -> str:
    base = _NORM_RE.sub("-", label.lower()).strip("-")
    ids = sorted({c.upper() for c in cve_ids})
    return "+".join([base, *ids]) if ids else base


def record_published(conn: sqlite3.Connection, clusters: list[Cluster]) -> None:
    for cluster in clusters:
        store.upsert_story(
            conn, fingerprint(cluster.label, cluster.cve_ids), cluster.label, cluster.cve_ids
        )
