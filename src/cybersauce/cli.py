"""CyberSauce CLI — run-once subcommands scheduled by Hermes cron.

  run        hourly: fetch -> screen -> chained report -> Slack
  fetch      ingest only; per-source health table
  report     manual digest / retry of vetted-but-unreported items
  discover   daily: discovery adapters + inbox drain -> candidates
  curate     daily: evaluate pending candidates -> verdicts (awaiting human)
  inbox      add a raw text drop for the next discover run
  candidates list / approve / reject (the human confirm gate)

Exit codes (for Hermes):
  0  success, or quiet period (nothing new / NO_RELEVANT_ITEMS)
  1  configuration error
  2  LLM failure
  3  Slack failure
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from dotenv import load_dotenv

from cybersauce import store
from cybersauce.config import ConfigError, load_config, load_sources
from cybersauce.models import Config, Source
from cybersauce.workers import curate as curate_worker
from cybersauce.workers import discover as discover_worker
from cybersauce.workers import fetch as fetch_worker
from cybersauce.workers import report as report_worker

EXIT_OK = 0
EXIT_CONFIG = 1
EXIT_LLM = 2
EXIT_SLACK = 3


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(prog="cybersauce")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="project root holding config.yaml / sources.yaml / state/",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="hourly pipeline: fetch, screen, report, post")
    run_p.add_argument("--dry-run", action="store_true", help="print report instead of posting")

    fetch_p = sub.add_parser("fetch", help="ingest sources and print the health table")
    fetch_p.add_argument("--source", help="fetch only the source with this name")

    report_p = sub.add_parser("report", help="digest vetted-but-unreported items")
    report_p.add_argument("--dry-run", action="store_true", help="print instead of posting")

    discover_p = sub.add_parser("discover", help="run discovery adapters + inbox drain")
    discover_p.add_argument(
        "--dry-run", action="store_true", help="print observations; persist nothing"
    )

    inbox_p = sub.add_parser("inbox", help="inbound text drops for discovery")
    inbox_sub = inbox_p.add_subparsers(dest="inbox_command", required=True)
    inbox_add_p = inbox_sub.add_parser("add", help="drop a URL / domain / handle")
    inbox_add_p.add_argument("text", help="e.g. https://blog.example, r/blueteamsec, @handle")

    curate_p = sub.add_parser("curate", help="evaluate pending candidates -> verdicts")
    curate_p.add_argument(
        "--dry-run", action="store_true", help="print metrics + would-be verdicts; persist nothing"
    )

    cand_p = sub.add_parser("candidates", help="the human confirm gate")
    cand_sub = cand_p.add_subparsers(dest="candidates_command", required=True)
    cand_sub.add_parser("list", help="show candidates awaiting confirmation")
    approve_p = cand_sub.add_parser("approve", help="enable an approved candidate")
    approve_p.add_argument("id", type=int)
    reject_p = cand_sub.add_parser("reject", help="reject a candidate")
    reject_p.add_argument("id", type=int)

    args = parser.parse_args()
    load_dotenv(args.root / ".env")

    try:
        config = load_config(args.root)
        conn = store.connect(args.root)
        sources = load_sources(args.root, conn)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return EXIT_CONFIG

    try:
        if args.command == "fetch":
            return cmd_fetch(sources, config, conn, args.source)
        if args.command == "report":
            return report_worker.run(sources, config, conn, dry_run=args.dry_run)
        if args.command == "discover":
            return discover_worker.run(sources, config, conn, dry_run=args.dry_run)
        if args.command == "inbox":
            drop_id = store.add_inbox_drop(conn, args.text)
            print(f"inbox drop #{drop_id} recorded; the next discover run will process it")
            return EXIT_OK
        if args.command == "curate":
            return curate_worker.run(sources, config, conn, dry_run=args.dry_run)
        if args.command == "candidates":
            return cmd_candidates(conn, args)
        return cmd_run(sources, config, conn, dry_run=args.dry_run)
    finally:
        conn.close()


def cmd_fetch(
    sources: list[Source], config: Config, conn, only: str | None
) -> int:
    if only:
        matches = [s for s in sources if s.name == only]
        if not matches:
            print(f"config error: no source named {only!r}", file=sys.stderr)
            return EXIT_CONFIG
        sources = matches
        # Explicit request overrides the enabled flags
        sources[0].enabled = True
        if sources[0].type == "nitter":
            config.nitter_enabled = True

    summary = fetch_worker.run(sources, config, conn)
    print(fetch_worker.health_table(sources, config, summary))
    return EXIT_OK


def cmd_candidates(conn, args) -> int:
    if args.candidates_command == "list":
        rows = store.candidates_by_status(conn, "pending", "approved", "accepted")
        if not rows:
            print("no candidates")
            return EXIT_OK
        for r in rows:
            reason = f" — {r['verdict_reason']}" if r["verdict_reason"] else ""
            print(f"#{r['id']:<4} {r['status']:9s} [{r['kind']}] {r['handle']} ({r['url']}){reason}")
        print("\napprove with: cybersauce candidates approve <id>")
        return EXIT_OK

    accept = args.candidates_command == "approve"
    try:
        row = store.gate_candidate(conn, args.id, accept=accept)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    if accept:
        print(
            f"accepted [{row['kind']}] {row['handle']} — it joins the source list"
            " on the next run"
        )
    else:
        print(f"rejected [{row['kind']}] {row['handle']}")
    return EXIT_OK


def cmd_run(sources: list[Source], config: Config, conn, dry_run: bool) -> int:
    summary = fetch_worker.run(sources, config, conn)
    print(
        f"fetched {len(summary.items)} items ({len(summary.errors)} errors),"
        f" {len(summary.new_keys)} new, {len(summary.vetted_keys)} vetted"
    )
    # Screen(Items) completion chains directly into report; the report's
    # exit code is the run's exit code so Hermes sees LLM/Slack failures.
    return report_worker.run(sources, config, conn, dry_run=dry_run)


if __name__ == "__main__":
    sys.exit(main())
