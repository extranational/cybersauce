"""SQLite state store: single database, WAL mode, all persistent state.

Trust boundary convention: ingesters insert rows with status='raw'; only the
security screen (cybersauce.screen) may promote rows to 'vetted' or
'quarantined'. The promote functions are module-private here (underscore
names, imported only by screen/) — consumers read vetted rows through the
public selectors below and have no write path to `status`.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cybersauce.models import Item
from cybersauce.pipeline.dedupe import item_key
from cybersauce.pipeline import sourcing

DB_FILE = "cybersauce.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    key         TEXT PRIMARY KEY,
    source      TEXT NOT NULL,
    title       TEXT NOT NULL,
    link        TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    raw_html    TEXT NOT NULL DEFAULT '',
    published   TEXT,                             -- ISO-8601 UTC or NULL
    first_seen  TEXT NOT NULL,                    -- ISO-8601 UTC
    status      TEXT NOT NULL DEFAULT 'raw',      -- raw|vetted|quarantined
    disposition TEXT NOT NULL DEFAULT 'pending',  -- pending|reported|expired|duplicate|low_impact
    impact      INTEGER,                          -- triage 0-10, NULL = untriaged
    cve_ids     TEXT NOT NULL DEFAULT '[]',       -- JSON list from triage
    cluster     TEXT,                             -- triage story label
    kind        TEXT,                             -- exploit-activity|cve|breach|research|advisory|noise
    triage_json TEXT                              -- full triage verdict JSON
);
CREATE INDEX IF NOT EXISTS idx_items_report
    ON items (status, disposition, first_seen);

CREATE TABLE IF NOT EXISTS candidates (
    id             INTEGER PRIMARY KEY,
    kind           TEXT NOT NULL,                 -- rss|reddit|twitter|mastodon|bluesky
    handle         TEXT NOT NULL,
    url            TEXT NOT NULL UNIQUE,
    status         TEXT NOT NULL DEFAULT 'seen',  -- seen|pending|approved|accepted|rejected
    deferred_until TEXT,
    first_seen     TEXT NOT NULL,
    verdict_reason TEXT,
    metrics        TEXT                            -- JSON, from the last curate evaluation
);

CREATE TABLE IF NOT EXISTS observations (
    id           INTEGER PRIMARY KEY,
    candidate_id INTEGER REFERENCES candidates(id),
    provenance   TEXT NOT NULL,                   -- link|inbox|graph|endorsement|search
    platform_kind TEXT NOT NULL,
    handle       TEXT NOT NULL,
    url          TEXT NOT NULL,
    evidence     TEXT NOT NULL DEFAULT '',
    observed_at  TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'raw'      -- raw|vetted|quarantined
);

CREATE TABLE IF NOT EXISTS inbox_drops (
    id        INTEGER PRIMARY KEY,
    text      TEXT NOT NULL,
    added_at  TEXT NOT NULL,
    via       TEXT NOT NULL DEFAULT 'cli',
    processed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS candidate_items (
    id           INTEGER PRIMARY KEY,
    candidate_id INTEGER NOT NULL REFERENCES candidates(id),
    title        TEXT NOT NULL,
    link         TEXT NOT NULL DEFAULT '',
    summary      TEXT NOT NULL DEFAULT '',
    published    TEXT,
    fetched_at   TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'raw'      -- raw|vetted|quarantined
);

CREATE TABLE IF NOT EXISTS runs (
    id      INTEGER PRIMARY KEY,
    kind    TEXT NOT NULL,                        -- fetch|report|discover|curate
    at      TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '{}'            -- JSON blob
);

CREATE TABLE IF NOT EXISTS screen_verdicts (
    id           INTEGER PRIMARY KEY,
    target_table TEXT NOT NULL,                   -- items|observations|candidate_items
    target_key   TEXT NOT NULL,                   -- items.key or row id as text
    verdict      TEXT NOT NULL,                   -- vetted|quarantined|released
    score        REAL NOT NULL DEFAULT 0,
    signals      TEXT NOT NULL DEFAULT '[]',      -- JSON [{name,severity,weight,excerpt}]
    engines      TEXT NOT NULL DEFAULT '[]',      -- JSON [{engine, error?}]
    screened_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_screen_verdicts_target
    ON screen_verdicts (target_table, target_key);

CREATE TABLE IF NOT EXISTS stories (
    fingerprint    TEXT PRIMARY KEY,  -- normalized cluster label + sorted CVE ids
    headline       TEXT NOT NULL,
    cve_ids        TEXT NOT NULL DEFAULT '[]',
    first_reported TEXT NOT NULL,
    last_updated   TEXT NOT NULL,
    report_count   INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS story_links (
    fingerprint     TEXT NOT NULL,
    url             TEXT NOT NULL,   -- normalized per dedupe.item_key rules
    role            TEXT NOT NULL,   -- coverage|original
    first_published TEXT NOT NULL,
    PRIMARY KEY (fingerprint, url)
);
CREATE INDEX IF NOT EXISTS idx_story_links_url ON story_links (url);

CREATE TABLE IF NOT EXISTS discovery_sightings (
    fingerprint  TEXT NOT NULL,
    url          TEXT NOT NULL,
    domain       TEXT NOT NULL,
    origin       TEXT NOT NULL,
    observed_at  TEXT NOT NULL,
    PRIMARY KEY (fingerprint, url)
);
CREATE INDEX IF NOT EXISTS idx_discovery_sightings_domain
    ON discovery_sightings (domain);

CREATE TABLE IF NOT EXISTS cve_cache (
    cve_id     TEXT PRIMARY KEY,
    cvss       REAL,
    vendor     TEXT NOT NULL DEFAULT '',
    product    TEXT NOT NULL DEFAULT '',
    fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS locks (
    name        TEXT PRIMARY KEY,
    acquired_at TEXT NOT NULL
);
"""

# Tables whose rows pass through the screen; guards every dynamic table name.
SCREENED_TABLES = {
    "items": "key",
    "observations": "id",
    "candidate_items": "id",
}

# Targets that may carry a verdict but own no row — enrichment material is
# transient. Deliberately NOT in SCREENED_TABLES: _pk_column guards every
# dynamic table name used in an UPDATE, so promotion and release stay strict.
VERDICT_ONLY_TABLES = frozenset({"enrich_material"})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect(root: Path) -> sqlite3.Connection:
    """Open (creating if needed) the state database; migrate legacy JSON
    state exactly once, on first creation."""
    path = root / "state" / DB_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    fresh = not path.exists()
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(_SCHEMA)
    _migrate_schema(conn)
    if fresh:
        _migrate_legacy_json(conn, root)
    return conn


def _migrate_schema(conn: sqlite3.Connection) -> None:
    """Additive column migrations for databases created by older versions."""
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(candidates)")}
    if "metrics" not in cols:
        with conn:
            conn.execute("ALTER TABLE candidates ADD COLUMN metrics TEXT")
    item_cols = {r["name"] for r in conn.execute("PRAGMA table_info(items)")}
    triage_cols = {
        "impact": "INTEGER",
        "cve_ids": "TEXT NOT NULL DEFAULT '[]'",
        "cluster": "TEXT",
        "kind": "TEXT",
        "triage_json": "TEXT",
    }
    with conn:
        for name, decl in triage_cols.items():
            if name not in item_cols:
                conn.execute(f"ALTER TABLE items ADD COLUMN {name} {decl}")


# --- one-time migration from the JSON-state era ---------------------------

def _migrate_legacy_json(conn: sqlite3.Connection, root: Path) -> None:
    """seen_cache.json -> reported items (so nothing re-posts);
    discovered.json -> candidates + link-provenance observations.
    The JSON files are left in place, now obsolete."""
    seen_path = root / "state" / "seen_cache.json"
    if seen_path.exists():
        try:
            cache = json.loads(seen_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            cache = {}
        with conn:
            for key, entry in cache.items():
                conn.execute(
                    "INSERT OR IGNORE INTO items"
                    " (key, source, title, link, first_seen, status, disposition)"
                    " VALUES (?, ?, ?, ?, ?, 'vetted', 'reported')",
                    (
                        key,
                        entry.get("source", "unknown"),
                        entry.get("title", ""),
                        key if not key.startswith("title:") else "",
                        entry.get("seen_at", _now_iso()),
                    ),
                )

    disc_path = root / "state" / "discovered.json"
    if disc_path.exists():
        try:
            discovered = json.loads(disc_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            discovered = {}
        with conn:
            for entry in discovered.values():
                status = entry.get("status", "seen")
                if status not in ("seen", "pending", "approved", "accepted", "rejected"):
                    status = "seen"
                cur = conn.execute(
                    "INSERT OR IGNORE INTO candidates"
                    " (kind, handle, url, status, first_seen)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (
                        entry.get("kind", "rss"),
                        entry.get("handle", ""),
                        entry.get("url", ""),
                        status,
                        entry.get("first_seen", _now_iso()),
                    ),
                )
                cand_id = cur.lastrowid
                for article_url in entry.get("sightings", []):
                    conn.execute(
                        "INSERT INTO observations"
                        " (candidate_id, provenance, platform_kind, handle, url,"
                        "  evidence, observed_at, status)"
                        " VALUES (?, 'link', ?, ?, ?, ?, ?, 'vetted')",
                        (
                            cand_id,
                            entry.get("kind", "rss"),
                            entry.get("handle", ""),
                            entry.get("url", ""),
                            f"linked from {article_url}",
                            entry.get("first_seen", _now_iso()),
                        ),
                    )


# --- items -----------------------------------------------------------------

def insert_raw_items(conn: sqlite3.Connection, items: list[Item]) -> list[str]:
    """INSERT OR IGNORE fetched items as raw rows; returns the keys that were
    actually new (idempotent across re-runs)."""
    new_keys: list[str] = []
    now = _now_iso()
    with conn:
        for item in items:
            key = item_key(item)
            cur = conn.execute(
                "INSERT OR IGNORE INTO items"
                " (key, source, title, link, summary, raw_html, published, first_seen)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    key,
                    item.source,
                    item.title,
                    item.link,
                    item.summary,
                    item.raw_html,
                    item.published.isoformat() if item.published else None,
                    now,
                ),
            )
            if cur.rowcount:
                new_keys.append(key)
    return new_keys


def _row_to_item(row: sqlite3.Row) -> Item:
    published = None
    if row["published"]:
        try:
            published = datetime.fromisoformat(row["published"])
        except ValueError:
            published = None
    return Item(
        source=row["source"],
        title=row["title"],
        link=row["link"],
        summary=row["summary"],
        raw_html=row["raw_html"],
        published=published,
    )


def count_expiring_cve(
    conn: sqlite3.Connection, freshness_hours: int, now: datetime
) -> int:
    """Pending kind='cve' rows about to be expired by select_report_rows.

    Held-for-a-score rows sit in this pool, so a rising count means the NVD
    lookup budget is starving the floor rather than the floor rejecting work.
    """
    cutoff = (now - timedelta(hours=freshness_hours)).isoformat()
    return conn.execute(
        "SELECT COUNT(*) FROM items"
        " WHERE status = 'vetted' AND disposition = 'pending'"
        "   AND kind = 'cve' AND first_seen < ?",
        (cutoff,),
    ).fetchone()[0]


def select_report_rows(
    conn: sqlite3.Connection,
    freshness_hours: int,
    now: datetime | None = None,
    expire: bool = True,
) -> tuple[list[sqlite3.Row], int]:
    """Vetted, pending rows in the freshness window (full rows, incl. triage
    columns); expires older pending rows unless expire=False."""
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(hours=freshness_hours)).isoformat()
    expired = 0
    with conn:
        if expire:
            expired = conn.execute(
                "UPDATE items SET disposition = 'expired'"
                " WHERE status = 'vetted' AND disposition = 'pending'"
                "   AND first_seen < ?",
                (cutoff,),
            ).rowcount
        rows = conn.execute(
            "SELECT * FROM items"
            " WHERE status = 'vetted' AND disposition = 'pending'"
            "   AND first_seen >= ?"
            " ORDER BY first_seen",
            (cutoff,),
        ).fetchall()
    return rows, expired


def select_report_batch(
    conn: sqlite3.Connection,
    freshness_hours: int,
    now: datetime | None = None,
    expire: bool = True,
) -> tuple[list[Item], list[str], int]:
    """Vetted, still-pending items inside the freshness window, plus their
    keys. Older pending items are marked expired in the same transaction
    (skipped with `expire=False` for dry runs); returns the expired count."""
    rows, expired = select_report_rows(conn, freshness_hours, now, expire)
    return [_row_to_item(r) for r in rows], [r["key"] for r in rows], expired


def mark_reported(conn: sqlite3.Connection, keys: list[str]) -> None:
    with conn:
        conn.executemany(
            "UPDATE items SET disposition = 'reported' WHERE key = ?",
            [(k,) for k in keys],
        )


def select_vetted_since(conn: sqlite3.Connection, since_iso: str) -> list[sqlite3.Row]:
    """Vetted item rows first seen after the cursor — discovery's read view."""
    return conn.execute(
        "SELECT * FROM items WHERE status = 'vetted' AND first_seen > ?"
        " ORDER BY first_seen",
        (since_iso,),
    ).fetchall()


def prune_items(conn: sqlite3.Connection, retention_days: int) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    with conn:
        return conn.execute(
            "DELETE FROM items WHERE first_seen < ?", (cutoff,)
        ).rowcount


# --- triage ---------------------------------------------------------------

def set_triage(
    conn: sqlite3.Connection,
    key: str,
    impact: int,
    cve_ids: list[str],
    cluster: str,
    kind: str,
    triage_json: str,
) -> None:
    with conn:
        conn.execute(
            "UPDATE items SET impact=?, cve_ids=?, cluster=?, kind=?, triage_json=?"
            " WHERE key=?",
            (impact, json.dumps(cve_ids), cluster, kind, triage_json, key),
        )


def untriaged_keys(conn: sqlite3.Connection, keys: list[str]) -> list[str]:
    if not keys:
        return []
    marks = ",".join("?" * len(keys))
    rows = conn.execute(
        f"SELECT key FROM items WHERE key IN ({marks}) AND impact IS NULL"
        " ORDER BY first_seen",
        keys,
    ).fetchall()
    return [r["key"] for r in rows]


def set_disposition(conn: sqlite3.Connection, keys: list[str], disposition: str) -> None:
    with conn:
        conn.executemany(
            "UPDATE items SET disposition = ? WHERE key = ?",
            [(disposition, k) for k in keys],
        )


# --- stories ---------------------------------------------------------------

def story_index(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM stories ORDER BY last_updated DESC"
    ).fetchall()


def upsert_story(
    conn: sqlite3.Connection, fingerprint: str, headline: str, cve_ids: list[str]
) -> None:
    now = _now_iso()
    with conn:
        conn.execute(
            "INSERT INTO stories (fingerprint, headline, cve_ids, first_reported, last_updated)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(fingerprint) DO UPDATE SET"
            "   last_updated = excluded.last_updated,"
            "   report_count = report_count + 1",
            (fingerprint, headline, json.dumps(cve_ids), now, now),
        )


def prune_stories(conn: sqlite3.Connection, retention_days: int) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    with conn:
        return conn.execute(
            "DELETE FROM stories WHERE last_updated < ?", (cutoff,)
        ).rowcount


def _normalize_url(url: str) -> str:
    """Same normalization as item keys, so a URL published as an item and the
    same URL chosen by enrichment collapse to one identity."""
    return item_key(Item(source="", title="", link=url, summary="", raw_html="",
                         published=None))


def record_story_links(
    conn: sqlite3.Connection, fingerprint: str, links: list[tuple[str, str]]
) -> None:
    """Record URLs published against a story. Idempotent per (story, url)."""
    now = _now_iso()
    with conn:
        for url, role in links:
            if not url:
                continue
            conn.execute(
                "INSERT OR IGNORE INTO story_links"
                " (fingerprint, url, role, first_published) VALUES (?, ?, ?, ?)",
                (fingerprint, _normalize_url(url), role, now),
            )


def published_urls(conn: sqlite3.Connection) -> set[str]:
    """Every URL any digest has already linked."""
    return {r["url"] for r in conn.execute("SELECT url FROM story_links")}


def story_has_source(conn: sqlite3.Connection, fingerprint: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM story_links WHERE fingerprint = ? AND role = 'original' LIMIT 1",
        (fingerprint,),
    ).fetchone()
    return row is not None


def prune_story_links(conn: sqlite3.Connection, retention_days: int) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    with conn:
        return conn.execute(
            "DELETE FROM story_links WHERE first_published < ?", (cutoff,)
        ).rowcount


# --- discovery sightings ------------------------------------------------------

def record_sightings(
    conn: sqlite3.Connection, fingerprint: str, sightings: list[tuple[str, str]]
) -> None:
    """Record outside-corpus URLs seen while enriching one published story.

    Idempotent per (story, url): a story citing one domain five times counts
    once. `origin` is 'result' (search) or 'citation' (attributed link).
    """
    now = _now_iso()
    with conn:
        for url, origin in sightings:
            if not url:
                continue
            normalized = _normalize_url(url)
            domain = sourcing.registrable(normalized)
            if not domain:
                continue
            conn.execute(
                "INSERT OR IGNORE INTO discovery_sightings"
                " (fingerprint, url, domain, origin, observed_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (fingerprint, normalized, domain, origin, now),
            )


def domain_sighting_counts(
    conn: sqlite3.Connection, min_stories: int
) -> list[sqlite3.Row]:
    """Domains seen across at least `min_stories` distinct published stories.

    Counting distinct fingerprints — not rows — is the point: one story that
    cites a domain repeatedly must not promote it on its own.
    """
    return conn.execute(
        "SELECT domain, COUNT(DISTINCT fingerprint) AS stories,"
        " MIN(fingerprint) AS sample_fingerprint"
        " FROM discovery_sightings GROUP BY domain"
        " HAVING COUNT(DISTINCT fingerprint) >= ?"
        " ORDER BY stories DESC, domain",
        (min_stories,),
    ).fetchall()


def source_link_domains(conn: sqlite3.Connection) -> dict[str, str]:
    """One representative registrable domain per source, from what it has
    actually published rather than its configured feed url.

    Sources fronted by a feed CDN (Feedburner etc.) have a feed url on a
    different host than their site; this recovers the real domain from an
    article the source has actually published.
    """
    rows = conn.execute(
        "SELECT source, MIN(link) AS link FROM items WHERE link != '' GROUP BY source"
    ).fetchall()
    domains = {}
    for row in rows:
        domain = sourcing.registrable(row["link"])
        if domain:
            domains[row["source"]] = domain
    return domains


def sightings_host_index(conn: sqlite3.Connection) -> dict[str, str]:
    """registrable-host -> fingerprint over every discovery sighting.

    One pass, deterministic: a host cited by several stories resolves to the
    most recently observed one (observed_at ascending, so later rows overwrite,
    fingerprint tie-break). A corroborating hint for the post-enrichment
    re-coverage backstop, never authoritative — a shared host like openai.com
    across unrelated stories is exactly why it only confirms, never fires alone.
    """
    index: dict[str, str] = {}
    for row in conn.execute(
        "SELECT domain, fingerprint FROM discovery_sightings"
        " ORDER BY observed_at ASC, fingerprint ASC"
    ):
        index[row["domain"]] = row["fingerprint"]
    return index


def prune_sightings(conn: sqlite3.Connection, retention_days: int) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    with conn:
        return conn.execute(
            "DELETE FROM discovery_sightings WHERE observed_at < ?", (cutoff,)
        ).rowcount


def recent_stories(conn: sqlite3.Connection, limit: int) -> list[sqlite3.Row]:
    """Most recently first-reported stories, newest first."""
    return conn.execute(
        "SELECT fingerprint, headline, cve_ids FROM stories"
        " ORDER BY first_reported DESC LIMIT ?",
        (limit,),
    ).fetchall()


# --- kv --------------------------------------------------------------------

def kv_get(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def kv_set(conn: sqlite3.Connection, key: str, value: str) -> None:
    with conn:
        conn.execute(
            "INSERT INTO kv (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


# --- cve cache -------------------------------------------------------------

def cve_cache_get(conn: sqlite3.Connection, cve_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM cve_cache WHERE cve_id = ?", (cve_id,)
    ).fetchone()


def cve_cache_put(
    conn: sqlite3.Connection,
    cve_id: str,
    cvss: float | None,
    vendor: str,
    product: str,
) -> None:
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO cve_cache (cve_id, cvss, vendor, product, fetched_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (cve_id, cvss, vendor, product, _now_iso()),
        )


# --- source noise ----------------------------------------------------------

def source_noise_rates(conn: sqlite3.Connection, days: int = 7) -> list[sqlite3.Row]:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    return conn.execute(
        "SELECT source, COUNT(*) AS total,"
        "       SUM(CASE WHEN kind = 'noise' THEN 1 ELSE 0 END) AS noise"
        " FROM items WHERE status = 'vetted' AND first_seen >= ? AND kind IS NOT NULL"
        " GROUP BY source",
        (cutoff,),
    ).fetchall()


# status promotion is the screen's exclusive write path (see module docstring)

def _promote_items(conn: sqlite3.Connection, keys: list[str], status: str) -> None:
    with conn:
        conn.executemany(
            "UPDATE items SET status = ? WHERE key = ? AND status = 'raw'",
            [(status, k) for k in keys],
        )


def _promote_observations(conn: sqlite3.Connection, ids: list[int], status: str) -> None:
    with conn:
        conn.executemany(
            "UPDATE observations SET status = ? WHERE id = ? AND status = 'raw'",
            [(status, i) for i in ids],
        )


def _promote_candidate_items(conn: sqlite3.Connection, ids: list[int], status: str) -> None:
    with conn:
        conn.executemany(
            "UPDATE candidate_items SET status = ? WHERE id = ? AND status = 'raw'",
            [(status, i) for i in ids],
        )


def _pk_column(table: str) -> str:
    if table not in SCREENED_TABLES:
        raise ValueError(f"not a screened table: {table!r}")
    return SCREENED_TABLES[table]


def _release_quarantined(conn: sqlite3.Connection, table: str, key: str | int) -> bool:
    """quarantined -> vetted for one row. Module-private: only the screen may
    change row status (same write barrier as the promote functions)."""
    pk = _pk_column(table)
    with conn:
        cur = conn.execute(
            f"UPDATE {table} SET status = 'vetted'"
            f" WHERE {pk} = ? AND status = 'quarantined'",
            (key,),
        )
    return bool(cur.rowcount)


# --- screen verdicts ---------------------------------------------------------

def insert_screen_verdict(
    conn: sqlite3.Connection,
    table: str,
    key: str | int,
    verdict: str,
    score: float,
    signals: list[dict],
    engines: list[dict],
) -> None:
    if table not in VERDICT_ONLY_TABLES:
        _pk_column(table)  # validate table name
    with conn:
        conn.execute(
            "INSERT INTO screen_verdicts"
            " (target_table, target_key, verdict, score, signals, engines, screened_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                table,
                str(key),
                verdict,
                score,
                json.dumps(signals, ensure_ascii=False),
                json.dumps(engines, ensure_ascii=False),
                _now_iso(),
            ),
        )


def screen_verdict_for(
    conn: sqlite3.Connection, table: str, key: str | int
) -> sqlite3.Row | None:
    """Latest verdict row for one screened row."""
    if table not in VERDICT_ONLY_TABLES:
        _pk_column(table)
    return conn.execute(
        "SELECT * FROM screen_verdicts WHERE target_table = ? AND target_key = ?"
        " ORDER BY id DESC LIMIT 1",
        (table, str(key)),
    ).fetchone()


_QUARANTINE_LABELS = {
    "items": "SELECT key AS k, source || ': ' || title AS label FROM items"
    " WHERE status = 'quarantined'",
    "observations": "SELECT id AS k, handle || ' ' || url AS label FROM observations"
    " WHERE status = 'quarantined'",
    "candidate_items": "SELECT id AS k, title AS label FROM candidate_items"
    " WHERE status = 'quarantined'",
}


def screen_verdict_by_id(conn: sqlite3.Connection, verdict_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM screen_verdicts WHERE id = ?", (verdict_id,)
    ).fetchone()


def quarantined_rows(conn: sqlite3.Connection) -> list[dict]:
    """All quarantined rows across screened tables with their latest verdict."""
    out: list[dict] = []
    for table, sql in _QUARANTINE_LABELS.items():
        for row in conn.execute(sql):
            verdict = screen_verdict_for(conn, table, row["k"])
            out.append(
                {
                    "target_table": table,
                    "target_key": row["k"] if table == "items" else int(row["k"]),
                    "verdict_id": verdict["id"] if verdict else None,
                    "label": row["label"],
                    "score": verdict["score"] if verdict else 0.0,
                    "signals": json.loads(verdict["signals"]) if verdict else [],
                    "engines": json.loads(verdict["engines"]) if verdict else [],
                    "screened_at": verdict["screened_at"] if verdict else "",
                }
            )
    return out


# --- runs -------------------------------------------------------------------

def record_run(conn: sqlite3.Connection, kind: str, summary: dict) -> None:
    with conn:
        conn.execute(
            "INSERT INTO runs (kind, at, summary) VALUES (?, ?, ?)",
            (kind, _now_iso(), json.dumps(summary, ensure_ascii=False)),
        )


def latest_run(conn: sqlite3.Connection, kind: str) -> dict | None:
    row = conn.execute(
        "SELECT at, summary FROM runs WHERE kind = ? ORDER BY id DESC LIMIT 1",
        (kind,),
    ).fetchone()
    if row is None:
        return None
    summary = json.loads(row["summary"])
    summary["at"] = row["at"]
    return summary


# --- inbox ------------------------------------------------------------------

def add_inbox_drop(conn: sqlite3.Connection, text: str, via: str = "cli") -> int:
    with conn:
        cur = conn.execute(
            "INSERT INTO inbox_drops (text, added_at, via) VALUES (?, ?, ?)",
            (text, _now_iso(), via),
        )
    return cur.lastrowid


def unprocessed_drops(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM inbox_drops WHERE processed = 0 ORDER BY id"
    ).fetchall()


def mark_drops_processed(conn: sqlite3.Connection, ids: list[int]) -> None:
    with conn:
        conn.executemany(
            "UPDATE inbox_drops SET processed = 1 WHERE id = ?", [(i,) for i in ids]
        )


# --- candidates + observations ----------------------------------------------

def insert_raw_observations(conn: sqlite3.Connection, observations: list) -> list[int]:
    """Adapter output lands raw; returns row ids for the screen."""
    ids: list[int] = []
    now = _now_iso()
    with conn:
        for ob in observations:
            cur = conn.execute(
                "INSERT INTO observations"
                " (provenance, platform_kind, handle, url, evidence, observed_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (ob.provenance, ob.kind, ob.handle, ob.url, ob.evidence, now),
            )
            ids.append(cur.lastrowid)
    return ids


def merge_vetted_observations(
    conn: sqlite3.Connection, known_urls: set[str]
) -> list[int]:
    """Attach vetted, unattached observations to candidates (creating rows as
    needed); observations pointing at already-configured sources are consumed
    without creating candidates. Returns touched candidate ids."""
    touched: set[int] = set()
    rows = conn.execute(
        "SELECT * FROM observations WHERE status = 'vetted' AND candidate_id IS NULL"
    ).fetchall()
    with conn:
        for row in rows:
            url_norm = row["url"].rstrip("/").lower()
            if url_norm in known_urls:
                # Already a configured source — nothing to discover here.
                conn.execute("DELETE FROM observations WHERE id = ?", (row["id"],))
                continue
            cand = conn.execute(
                "SELECT id FROM candidates WHERE url = ?", (row["url"],)
            ).fetchone()
            if cand is None:
                cur = conn.execute(
                    "INSERT INTO candidates (kind, handle, url, first_seen)"
                    " VALUES (?, ?, ?, ?)",
                    (row["platform_kind"], row["handle"], row["url"], _now_iso()),
                )
                cand_id = cur.lastrowid
            else:
                cand_id = cand["id"]
            conn.execute(
                "UPDATE observations SET candidate_id = ? WHERE id = ?",
                (cand_id, row["id"]),
            )
            touched.add(cand_id)
    return sorted(touched)


def promote_candidates(
    conn: sqlite3.Connection, thresholds: dict[str, int]
) -> list[sqlite3.Row]:
    """seen -> pending once a candidate's vetted evidence meets its
    provenance threshold (distinct evidence strings for link provenance;
    inbox provenance promotes immediately via threshold 1)."""
    promoted: list[sqlite3.Row] = []
    seen = conn.execute("SELECT * FROM candidates WHERE status = 'seen'").fetchall()
    with conn:
        for cand in seen:
            rows = conn.execute(
                "SELECT provenance, COUNT(DISTINCT evidence) AS n FROM observations"
                " WHERE candidate_id = ? AND status = 'vetted' GROUP BY provenance",
                (cand["id"],),
            ).fetchall()
            for row in rows:
                threshold = thresholds.get(row["provenance"])
                if threshold is not None and row["n"] >= threshold:
                    conn.execute(
                        "UPDATE candidates SET status = 'pending' WHERE id = ?",
                        (cand["id"],),
                    )
                    promoted.append(cand)
                    break
    return promoted


def candidates_by_status(conn: sqlite3.Connection, *statuses: str) -> list[sqlite3.Row]:
    marks = ",".join("?" for _ in statuses)
    return conn.execute(
        f"SELECT * FROM candidates WHERE status IN ({marks}) ORDER BY id", statuses
    ).fetchall()


def candidate_observations(conn: sqlite3.Connection, candidate_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM observations WHERE candidate_id = ? AND status = 'vetted'"
        " ORDER BY id",
        (candidate_id,),
    ).fetchall()


def curation_queue(
    conn: sqlite3.Connection, limit: int, now: datetime | None = None
) -> list[sqlite3.Row]:
    """Pending candidates plus deferred ones past their deferred_until."""
    now_iso = (now or datetime.now(timezone.utc)).isoformat()
    return conn.execute(
        "SELECT * FROM candidates"
        " WHERE status = 'pending'"
        "    AND (deferred_until IS NULL OR deferred_until <= ?)"
        " ORDER BY id LIMIT ?",
        (now_iso, limit),
    ).fetchall()


def set_candidate_verdict(
    conn: sqlite3.Connection,
    candidate_id: int,
    status: str,
    reason: str,
    deferred_until: str | None = None,
    metrics: dict | None = None,
) -> None:
    with conn:
        conn.execute(
            "UPDATE candidates SET status = ?, verdict_reason = ?, deferred_until = ?,"
            " metrics = ? WHERE id = ?",
            (
                status,
                reason,
                deferred_until,
                json.dumps(metrics) if metrics else None,
                candidate_id,
            ),
        )


def candidate_by_id(conn: sqlite3.Connection, candidate_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM candidates WHERE id = ?", (candidate_id,)
    ).fetchone()


def gate_candidate(conn: sqlite3.Connection, candidate_id: int, accept: bool) -> sqlite3.Row:
    """The human confirm gate: approved -> accepted (or rejected)."""
    row = conn.execute(
        "SELECT * FROM candidates WHERE id = ?", (candidate_id,)
    ).fetchone()
    if row is None:
        raise ValueError(f"no candidate with id {candidate_id}")
    if accept and row["status"] != "approved":
        raise ValueError(
            f"candidate {candidate_id} is {row['status']!r}, not 'approved'"
        )
    with conn:
        conn.execute(
            "UPDATE candidates SET status = ? WHERE id = ?",
            ("accepted" if accept else "rejected", candidate_id),
        )
    return row


def accepted_candidates(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM candidates WHERE status = 'accepted' ORDER BY id"
    ).fetchall()


# --- candidate history items --------------------------------------------------

def insert_raw_candidate_items(
    conn: sqlite3.Connection, candidate_id: int, items: list[Item]
) -> list[int]:
    ids: list[int] = []
    now = _now_iso()
    with conn:
        for item in items:
            cur = conn.execute(
                "INSERT INTO candidate_items"
                " (candidate_id, title, link, summary, published, fetched_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    candidate_id,
                    item.title,
                    item.link,
                    item.summary,
                    item.published.isoformat() if item.published else None,
                    now,
                ),
            )
            ids.append(cur.lastrowid)
    return ids


def candidate_items_by_status(
    conn: sqlite3.Connection, candidate_id: int, status: str
) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM candidate_items WHERE candidate_id = ? AND status = ?"
        " ORDER BY id",
        (candidate_id, status),
    ).fetchall()


def prune_candidate_items(conn: sqlite3.Connection, candidate_id: int) -> None:
    with conn:
        conn.execute(
            "DELETE FROM candidate_items WHERE candidate_id = ?", (candidate_id,)
        )
