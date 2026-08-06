"""Cross-run story memory: fingerprints published clusters so later coverage
of the same story is suppressed (or promoted to an UPDATE)."""
from __future__ import annotations

import json
import re
import sqlite3

from cybersauce import store
from cybersauce.pipeline.triage import Cluster

_NORM_RE = re.compile(r"[^a-z0-9]+")


def fingerprint(label: str, cve_ids: list[str]) -> str:
    base = _NORM_RE.sub("-", label.lower()).strip("-")
    ids = sorted({c.upper() for c in cve_ids})
    return "+".join([base, *ids]) if ids else base


# --- token matching -------------------------------------------------------
# Exact fingerprint equality never fires in practice: the label is LLM-written
# and drifts between runs ("...-hack" vs "...-attack", words reordered, a CVE
# id appended). Matching on the word set instead survives that drift, and
# dropping CVE number fragments keeps "foo" and "foo-cve-2026-16232" identical.

def label_tokens(label: str) -> set[str]:
    """Word set of a label or fingerprint, minus CVE-id fragments."""
    words = _NORM_RE.sub("-", label.lower()).strip("-").split("-")
    return {w for w in words if w and w != "cve" and not w.isdigit()}


def similarity(a: set[str], b: set[str]) -> float:
    """Jaccard overlap; 0.0 when either side is empty."""
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _row_cve_ids(row) -> set[str]:
    try:
        return {c.upper() for c in json.loads(row["cve_ids"] or "[]")}
    except (TypeError, ValueError):
        return set()


def _row_tokens(row) -> set[str]:
    return label_tokens(row["fingerprint"]) | _row_cve_ids(row)


def match_published(
    label: str, cve_ids: list[str], index_rows: list, threshold: float
) -> str | None:
    """Fingerprint of the published story this label is re-coverage of, or None.

    Best score wins; ties go to the most recently updated story."""
    tokens = label_tokens(label) | {c.upper() for c in cve_ids}
    best: tuple[float, str, str] | None = None
    for row in index_rows:
        score = similarity(tokens, _row_tokens(row))
        if score < threshold:
            continue
        key = (score, row["last_updated"] or "", row["fingerprint"])
        if best is None or key > best:
            best = key
    return best[2] if best else None


def candidates_for(token_sets: list[set[str]], index_rows: list, limit: int) -> list:
    """Published stories worth showing the triage LLM: those sharing at least
    one token or CVE id with the batch, best overlap first, capped at `limit`.

    The full index runs to hundreds of rows (~24k tokens); handing the model
    only plausible candidates is both cheaper and markedly more accurate."""
    scored = []
    for row in index_rows:
        row_tokens = _row_tokens(row)
        overlap = max((len(ts & row_tokens) for ts in token_sets), default=0)
        if overlap:
            scored.append((overlap, row["last_updated"] or "", row))
    scored.sort(key=lambda s: (s[0], s[1]), reverse=True)
    return [row for _, _, row in scored[:limit]]


def record_published(
    conn: sqlite3.Connection, clusters: list[Cluster], enrichments: dict | None = None
) -> None:
    """Fingerprint each published story and record the URLs it linked, so a
    later run can neither relink the same URL nor re-report the same story."""
    enrichments = enrichments or {}
    for cluster in clusters:
        fp = fingerprint(cluster.label, cluster.cve_ids)
        store.upsert_story(conn, fp, cluster.label, cluster.cve_ids)
        enrichment = enrichments.get(cluster.label)
        links: list[tuple[str, str]] = []
        if enrichment is not None:
            if enrichment.best_coverage_url:
                links.append((enrichment.best_coverage_url, "coverage"))
            if enrichment.original_source_url:
                links.append((enrichment.original_source_url, "original"))
        # story_block falls back to the cluster's own link when enrichment
        # supplied no coverage URL — the ledger has to record what was shown.
        if not any(role == "coverage" for _, role in links):
            for row in cluster.rows:
                if row["link"]:
                    links.append((row["link"], "coverage"))
                    break
        store.record_story_links(conn, fp, links)
        if enrichment is not None and enrichment.sightings:
            store.record_sightings(
                conn, fp, [(s.url, s.origin) for s in enrichment.sightings]
            )
