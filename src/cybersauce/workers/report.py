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

from cybersauce import runlock, store
from cybersauce.config import ConfigError, require_env
from cybersauce.models import Config, Source
from cybersauce.pipeline import mdx, publish, slack
from cybersauce.pipeline.synthesize import NO_RELEVANT_ITEMS, clean_report, synthesize
from cybersauce.report_context import build_context, build_envelope, load_template

EXIT_OK = 0
EXIT_CONFIG = 1
EXIT_LLM = 2
EXIT_SLACK = 3
EXIT_MDX = 4  # Slack already posted; items marked reported, digest not on the site


def run(
    sources: list[Source],
    config: Config,
    conn: sqlite3.Connection,
    dry_run: bool = False,
) -> int:
    if not runlock.acquire(conn, "report"):
        print("another report run in progress; exiting")
        return EXIT_OK
    try:
        return _run_locked(sources, config, conn, dry_run)
    finally:
        runlock.release(conn, "report")


def _run_locked(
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
    now = datetime.now(timezone.utc)
    context = build_context(
        items=items,
        errors=latest_fetch.get("errors", []),
        expired_count=expired,
        source_count=enabled_count,
        config=config,
        now=now,
    )
    prompt = build_envelope(
        load_template(config.root), context, untrusted={"items_json", "errors"}
    )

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
        if config.mdx.get("enabled") and report.strip() != NO_RELEVANT_ITEMS:
            try:
                date_iso = mdx.date_iso_for(now)
                content = mdx.validate(
                    mdx.strip_fences(mdx.generate(report, config, date_iso)),
                    date_iso,
                    report,
                )
            except Exception as e:
                # A dry run that would fail for real should say so.
                print(f"MDX generation failure (dry run): {e}", file=sys.stderr)
                return EXIT_MDX
            print("\n--- mdx (dry run, not published) ---\n")
            print(content)
        return EXIT_OK

    posted = 0
    mdx_file = mdx_error = None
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
        mdx_file, mdx_error = _publish_mdx(report, config, now)

    store.mark_reported(conn, keys)
    summary = {"items": len(items), "posted_messages": posted}
    if config.mdx.get("enabled"):
        summary["mdx_file"] = mdx_file
        summary["mdx_error"] = mdx_error
    store.record_run(conn, "report", summary)
    return EXIT_MDX if mdx_error else EXIT_OK


def _publish_mdx(
    report_text: str, config: Config, now: datetime
) -> tuple[str | None, str | None]:
    """Generate, validate, and push the MDX digest for a just-posted report.
    Returns (filename, None) on success, (None, error) on failure, and
    (None, None) when disabled. Never raises: Slack already succeeded, so the
    caller must still mark the batch reported."""
    if not config.mdx.get("enabled"):
        return None, None
    try:
        date_iso = mdx.date_iso_for(now)
        raw = mdx.generate(report_text, config, date_iso)
        content = mdx.validate(mdx.strip_fences(raw), date_iso, report_text)
        filename = mdx.filename_for(now)
        site_repo = (config.root / config.mdx.get("site_repo", "../site")).resolve()
        path = publish.publish(content, filename, site_repo, filename.removesuffix(".mdx"))
    except Exception as e:
        print(f"MDX publish failure: {e}", file=sys.stderr)
        return None, str(e)[:500]
    print(f"published {path}")
    return filename, None
