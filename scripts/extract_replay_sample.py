"""Freeze a replay sample from the live DB into a test fixture.

The sample includes EVERY item carrying a recorded verdict, plus a random
remainder up to --limit, so no signal-bearing row is lost to sampling. Feed
content is public; nothing is scrubbed.

Usage: python scripts/extract_replay_sample.py [--db state/cybersauce.db]
                                               [--limit 1500]
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

RAW_HTML_CAP = 20_000
OUT = Path("tests/fixtures/replay_sample.jsonl")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="state/cybersauce.db")
    ap.add_argument("--limit", type=int, default=1500)
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()

    # Read-only URI: this script only ever SELECTs, but the DB is the live
    # production database, so make it impossible to write by accident.
    db_uri = Path(args.db).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(db_uri, uri=True)
    conn.row_factory = sqlite3.Row

    # SafePrompt signals recorded in production, keyed by item key.
    recorded: dict[str, list[dict]] = {}
    for row in conn.execute(
        "SELECT target_key, signals FROM screen_verdicts WHERE target_table = 'items'"
    ):
        signals = [
            s for s in json.loads(row["signals"]) if s.get("name") == "safeprompt_unsafe"
        ]
        if signals:
            recorded[row["target_key"]] = signals

    # Every item with a verdict, then a random remainder.
    with_verdict = set(
        r["target_key"]
        for r in conn.execute(
            "SELECT DISTINCT target_key FROM screen_verdicts WHERE target_table = 'items'"
        )
    )
    rows: dict[str, sqlite3.Row] = {}
    for row in conn.execute("SELECT key, title, summary, raw_html FROM items"):
        if row["key"] in with_verdict:
            rows[row["key"]] = row
    remaining = args.limit - len(rows)
    if remaining > 0:
        for row in conn.execute(
            "SELECT key, title, summary, raw_html FROM items"
            " WHERE key NOT IN (SELECT DISTINCT target_key FROM screen_verdicts"
            "                   WHERE target_table = 'items')"
            " ORDER BY random() LIMIT ?",
            (remaining,),
        ):
            rows[row["key"]] = row

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for key, row in rows.items():
            fh.write(
                json.dumps(
                    {
                        "key": key,
                        "title": row["title"] or "",
                        "summary": row["summary"] or "",
                        "raw_html": (row["raw_html"] or "")[:RAW_HTML_CAP],
                        "signals": recorded.get(key, []),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    print(f"wrote {len(rows)} rows to {out_path} ({len(recorded)} with SafePrompt signals)")


if __name__ == "__main__":
    main()
