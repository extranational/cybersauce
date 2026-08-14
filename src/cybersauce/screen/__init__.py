"""The security screen: the sole path from raw to vetted state for stored rows.

Every piece of untrusted input — fetched items, discovery observations,
inbox-derived observations, candidate history — passes through here before
any consumer (report, discover merge, curate) can see it. These entry points
are the only callers of the store's module-private promote/release functions,
so the raw|vetted|quarantined write path stays inside this package.

Material that is never stored (enrichment pages, search snippets) is screened
by screen_text, which applies the same policy without touching any table.
"""
from __future__ import annotations

import os
import sqlite3
import sys

from cybersauce import store
from cybersauce.models import Config
from cybersauce.screen.engine import ScanResult, Screener, Signal

VETTED = "vetted"
QUARANTINED = "quarantined"

DEFAULT_QUARANTINE_SCORE = 3.0


_warned: set[str] = set()


def _warn_once(message: str) -> None:
    if message not in _warned:
        _warned.add(message)
        print(message, file=sys.stderr)


def _build_engines(config: Config) -> list[Screener]:
    """Engine roster from config. Heuristics always-on; SafePrompt optional
    (needs SAFEPROMPT_API_KEY and safeprompt.enabled)."""
    from cybersauce.screen.heuristics import HeuristicScreener
    from cybersauce.screen.safeprompt import SafePromptScreener

    engines: list[Screener] = [HeuristicScreener(config.screen)]
    sp_cfg = config.screen.get("safeprompt") or {}
    if sp_cfg.get("enabled", True):
        api_key = os.environ.get("SAFEPROMPT_API_KEY", "").strip()
        if api_key:
            engines.append(SafePromptScreener(config.screen, api_key))
        else:
            _warn_once("screen: SafePrompt disabled (no SAFEPROMPT_API_KEY)")
    return engines


def _scan_row(
    engines: list[Screener], fields: dict[str, str], kind: str
) -> tuple[list[Signal], list[dict]]:
    """Run every engine over one row's fields. A crash never breaks cron, but
    it does fail CLOSED: an engine that raises leaves the row unscreened by
    that engine, so we cannot vouch for it and emit a hard signal that
    quarantines it (releasable by an operator). This is distinct from an
    engine that reports an *outage* without raising (SafePrompt returns
    ScanResult.error rather than raising): that degrades to the surviving
    engines and the row is still decided on their signals, so a hosted-API
    blip cannot quarantine the whole feed."""
    signals: list[Signal] = []
    engine_meta: list[dict] = []
    for engine in engines:
        try:
            result: ScanResult = engine.scan(fields, kind=kind)
        except Exception as e:  # noqa: BLE001 — screening must not break cron
            engine_meta.append({"engine": engine.name, "error": str(e)[:300]})
            signals.append(
                Signal(
                    name="screener_error",
                    severity="hard",
                    weight=0.0,
                    excerpt=f"{engine.name}: {str(e)[:100]}",
                )
            )
            print(f"screen: engine {engine.name} failed: {e}", file=sys.stderr)
            continue
        meta: dict = {"engine": result.engine}
        if result.error:
            meta["error"] = result.error[:300]
        engine_meta.append(meta)
        signals.extend(result.signals)
    return signals, engine_meta


def _decide(signals: list[Signal], config: Config) -> tuple[str, float]:
    """Apply the quarantine policy; returns (verdict, soft_score)."""
    threshold = float(
        (config.screen.get("heuristics") or {}).get(
            "quarantine_score", DEFAULT_QUARANTINE_SCORE
        )
    )
    soft = [s for s in signals if s.severity == "soft"]
    score = sum(s.weight for s in soft)
    if any(s.severity == "hard" for s in signals):
        return QUARANTINED, score
    classes = {s.name for s in soft}
    if len(classes) >= 2 and score >= threshold:
        return QUARANTINED, score
    return VETTED, score


def _screen_with(
    engines: list[Screener], fields: dict[str, str], config: Config, *, kind: str
) -> tuple[str, float, list[Signal], list[dict]]:
    """Scan with a given engine roster and apply the quarantine policy.

    Unlike _scan_row, engine exceptions PROPAGATE. Callers of stateless
    screening decide their own failure posture: enrichment pages fail closed
    on both a crash and an engine-reported outage (a transient page is
    discardable). Stored rows (_scan_row) fail closed on a crash too, but
    tolerate a SafePrompt outage by screening on the surviving engines — a
    hosted-API blip must not quarantine the whole feed.

    Engines that report an outage without raising (ScanResult.error — the
    hosted SafePrompt engine catches its own exceptions) are surfaced in
    engine_meta, mirroring _scan_row, so a caller can see the verdict came
    from a degraded roster instead of silently screening with fewer engines.
    """
    signals: list[Signal] = []
    engine_meta: list[dict] = []
    for engine in engines:
        result: ScanResult = engine.scan(fields, kind=kind)
        meta: dict = {"engine": result.engine}
        if result.error:
            meta["error"] = result.error[:300]
        engine_meta.append(meta)
        signals.extend(result.signals)
    verdict, score = _decide(signals, config)
    return verdict, score, signals, engine_meta


def screen_text(
    fields: dict[str, str], config: Config, *, kind: str
) -> tuple[str, float, list[Signal], list[dict]]:
    """Screen material that never becomes a row — enrichment pages, search
    snippets, red-team corpus text.

    The screen remains the sole path from raw to vetted for STORED rows; this
    covers in-memory material, touching no tables.

    Honors the operator killswitch exactly like _screen_rows: disabled means
    everything passes unscreened, with a warning.
    """
    if not config.screen.get("enabled", True):
        _warn_once("screen: DISABLED — passing text unscreened")
        return VETTED, 0.0, [], []
    return _screen_with(_build_engines(config), fields, config, kind=kind)


def _screen_rows(
    conn: sqlite3.Connection,
    config: Config,
    table: str,
    keys: list,
    row_fields: dict,
    kind: str,
    promote,
    extra_signals: dict | None = None,
) -> list:
    """Shared orchestration: scan -> decide -> partition -> promote -> record."""
    if not keys:
        return []
    if not config.screen.get("enabled", True):
        print("screen: DISABLED — promoting all rows unscreened", file=sys.stderr)
        promote(conn, keys, VETTED)
        return keys

    engines = _build_engines(config)
    vetted, quarantined = [], []
    verdicts = []  # (key, verdict, score, signals, engine_meta)
    for key in keys:
        signals, engine_meta = _scan_row(engines, row_fields.get(key, {}), kind)
        signals.extend((extra_signals or {}).get(key, []))
        verdict, score = _decide(signals, config)
        (quarantined if verdict == QUARANTINED else vetted).append(key)
        # Record a verdict whenever there is anything to review or tune on;
        # clean vetted rows stay noise-free.
        if signals or verdict == QUARANTINED or any("error" in m for m in engine_meta):
            verdicts.append((key, verdict, score, signals, engine_meta))

    promote(conn, vetted, VETTED)
    promote(conn, quarantined, QUARANTINED)
    for key, verdict, score, signals, engine_meta in verdicts:
        store.insert_screen_verdict(
            conn,
            table,
            key,
            verdict,
            score,
            [s.as_dict() for s in signals],
            engine_meta,
        )
    return vetted


def screen_items(
    conn: sqlite3.Connection, keys: list[str], config: Config
) -> list[str]:
    """Screen freshly fetched items; returns the keys promoted to vetted.

    Invariant: no unscanned bytes flow downstream. raw_html is scanned in
    full; if it exceeds max_scan_chars the STORED value is truncated to the
    scanned prefix, so link_extraction/curation can never re-parse content
    the screen did not see."""
    cap = int(
        (config.screen.get("heuristics") or {}).get("max_scan_chars", 262_144)
    )
    row_fields: dict[str, dict[str, str]] = {}
    extra_signals: dict[str, list[Signal]] = {}
    for key in keys:
        row = conn.execute(
            "SELECT title, summary, raw_html FROM items WHERE key = ?", (key,)
        ).fetchone()
        if row is None:
            continue
        raw_html = row["raw_html"]
        if len(raw_html) > cap:
            raw_html = raw_html[:cap]
            with conn:
                conn.execute(
                    "UPDATE items SET raw_html = ? WHERE key = ?", (raw_html, key)
                )
            extra_signals[key] = [
                Signal(
                    name="truncated_raw_html",
                    severity="note",
                    weight=0.0,
                    excerpt=f"raw_html truncated to first {cap} chars",
                )
            ]
        row_fields[key] = {
            "title": row["title"],
            "summary": row["summary"],
            "raw_html": raw_html,
        }
    return _screen_rows(
        conn,
        config,
        "items",
        keys,
        row_fields,
        "item",
        store._promote_items,
        extra_signals,
    )


def screen_observations(
    conn: sqlite3.Connection, ids: list[int], config: Config
) -> list[int]:
    """Screen discovery/inbox observations (Screen(Sources)/Screen(Inbox)).
    Never chains into report."""
    row_fields = {}
    for oid in ids:
        row = conn.execute(
            "SELECT handle, url, evidence FROM observations WHERE id = ?", (oid,)
        ).fetchone()
        if row is not None:
            row_fields[oid] = {
                "handle": row["handle"],
                "url": row["url"],
                "evidence": row["evidence"],
            }
    return _screen_rows(
        conn,
        config,
        "observations",
        ids,
        row_fields,
        "observation",
        store._promote_observations,
    )


def screen_candidate_items(
    conn: sqlite3.Connection, ids: list[int], config: Config
) -> list[int]:
    """Screen a candidate's fetched history before curation metrics or
    prompts see it."""
    row_fields = {}
    for cid in ids:
        row = conn.execute(
            "SELECT title, summary FROM candidate_items WHERE id = ?", (cid,)
        ).fetchone()
        if row is not None:
            row_fields[cid] = {"title": row["title"], "summary": row["summary"]}
    return _screen_rows(
        conn,
        config,
        "candidate_items",
        ids,
        row_fields,
        "candidate_item",
        store._promote_candidate_items,
    )


def release(conn: sqlite3.Connection, table: str, key: str | int) -> bool:
    """Operator override: quarantined -> vetted, with a released verdict
    recorded. Returns False if the row wasn't quarantined."""
    if not store._release_quarantined(conn, table, key):
        return False
    store.insert_screen_verdict(conn, table, key, "released", 0.0, [], [])
    return True


def quarantine_listing(conn: sqlite3.Connection) -> list[dict]:
    """Everything currently quarantined, with verdict detail for the CLI."""
    return store.quarantined_rows(conn)
