"""Report worker: turn vetted-but-unreported items into a Slack digest.

Chained in-process after Screen(Items) in the hourly `run`; also runs
standalone (`cybersauce report`) for manual digests and retries. Selection
is by database state, not "what this run fetched" — a failed report is
automatically retried on the next hourly run because nothing gets marked
reported on failure.
"""
from __future__ import annotations

import sqlite3
import sys
from datetime import datetime, timezone

from cybersauce import store
from cybersauce.config import ConfigError, require_env
from cybersauce.models import Config, Source
from cybersauce.pipeline import slack
from cybersauce.pipeline.synthesize import NO_RELEVANT_ITEMS, clean_report, synthesize
from cybersauce.report_context import build_context, load_template, render

EXIT_OK = 0
EXIT_CONFIG = 1
EXIT_LLM = 2
EXIT_SLACK = 3


def run(
    sources: list[Source],
    config: Config,
    conn: sqlite3.Connection,
    dry_run: bool = False,
) -> int:
    items, keys, expired = store.select_report_batch(
        conn, config.report_freshness_hours, expire=not dry_run
    )
    if expired:
        print(f"expired {expired} stale pending item(s)")

    if not items:
        print("quiet period: nothing new to report")
        if not dry_run:
            store.record_run(conn, "report", {"items": 0, "posted_messages": 0})
        return EXIT_OK

    latest_fetch = store.latest_run(conn, "fetch") or {}
    enabled_count = sum(
        1
        for s in sources
        if s.enabled and not (s.type == "nitter" and not config.nitter_enabled)
    )
    context = build_context(
        items=items,
        errors=latest_fetch.get("errors", []),
        expired_count=expired,
        source_count=enabled_count,
        config=config,
        now=datetime.now(timezone.utc),
    )
    prompt = render(load_template(config.root), context)

    try:
        report = clean_report(synthesize(prompt, config))
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    except Exception as e:
        print(f"LLM failure: {e}", file=sys.stderr)
        return EXIT_LLM

    if dry_run:
        print("\n--- report (dry run, not posted) ---\n")
        print(report)
        return EXIT_OK

    posted = 0
    if report.strip() == NO_RELEVANT_ITEMS:
        # Considered-and-dismissed: mark reported so it isn't re-judged hourly.
        print("quiet period: LLM found no relevant items")
    else:
        try:
            token = require_env("SLACK_BOT_TOKEN")
            posted = slack.post(report, config.slack_channel, token)
        except ConfigError as e:
            print(f"config error: {e}", file=sys.stderr)
            return EXIT_CONFIG
        except Exception as e:
            # Nothing marked reported: these items retry next hour.
            print(f"Slack failure: {e}", file=sys.stderr)
            return EXIT_SLACK
        print(f"posted {posted} message(s) to {config.slack_channel}")

    store.mark_reported(conn, keys)
    store.record_run(
        conn, "report", {"items": len(items), "posted_messages": posted}
    )
    return EXIT_OK
