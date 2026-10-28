"""CyberSauce CLI — run-once subcommands scheduled by Hermes cron.

  run        hourly: fetch -> screen -> chained report -> Slack
  fetch      ingest only; per-source health table
  report     manual digest / retry of vetted-but-unreported items
  discover   daily: discovery adapters + inbox drain -> candidates
  curate     daily: evaluate pending candidates -> verdicts (awaiting human)
  inbox      add a raw text drop for the next discover run
  candidates list / approve / reject (the human confirm gate)
  quarantine list / show / release (rows the security screen refused)

Exit codes (for Hermes):
  0  success, or quiet period (nothing new / NO_RELEVANT_ITEMS)
  1  configuration error
  2  LLM failure
  3  Slack failure
  4  MDX generation/validation/publish failure (Slack already posted;
     items marked reported — the digest just never reached the website)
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
EXIT_MDX = 4


def positive_int(value: str) -> int:
    """Argparse type for hour/count overrides that must be greater than zero."""
    try:
        parsed = int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError("must be an integer") from e
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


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
    run_p.add_argument(
        "--lookback-hours",
        type=positive_int,
        help="override config.yaml lookback_hours for this run",
    )

    fetch_p = sub.add_parser("fetch", help="ingest sources and print the health table")
    fetch_p.add_argument("--source", help="fetch only the source with this name")
    fetch_p.add_argument(
        "--lookback-hours",
        type=positive_int,
        help="override config.yaml lookback_hours for this fetch",
    )

    report_p = sub.add_parser("report", help="digest vetted-but-unreported items")
    report_p.add_argument("--dry-run", action="store_true", help="print instead of posting")

    discover_p = sub.add_parser("discover", help="run discovery adapters + inbox drain")
    discover_p.add_argument(
        "--dry-run", action="store_true", help="print observations; persist nothing"
    )
    discover_p.add_argument(
        "--backfill", nargs="?", type=int, const=200, default=None, metavar="N",
        help="one-shot: replay searches over the N most recent stories (default"
        " 200 if given with no value, capped), then exit",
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
    show_p = cand_sub.add_parser("show", help="full detail: metrics, evidence, sample posts")
    show_p.add_argument("id", type=int, help="candidate id (the #N from 'candidates list')")
    approve_p = cand_sub.add_parser("approve", help="enable an approved candidate")
    approve_p.add_argument("id", type=int, help="candidate id (the #N from 'candidates list')")
    reject_p = cand_sub.add_parser("reject", help="reject a candidate")
    reject_p.add_argument("id", type=int, help="candidate id (the #N from 'candidates list')")

    quar_p = sub.add_parser("quarantine", help="review rows the security screen refused")
    quar_sub = quar_p.add_subparsers(dest="quarantine_command", required=True)
    quar_sub.add_parser("list", help="show quarantined rows and why")
    qshow_p = quar_sub.add_parser("show", help="full signal detail for one entry")
    qshow_p.add_argument("id", type=int, help="entry id (the Q<N> from 'quarantine list')")
    qrel_p = quar_sub.add_parser("release", help="operator override: quarantined -> vetted")
    qrel_p.add_argument("id", type=int, help="entry id (the Q<N> from 'quarantine list')")

    args = parser.parse_args()
    load_dotenv(args.root / ".env")

    try:
        config = load_config(args.root)
        conn = store.connect(args.root)
        sources = load_sources(args.root, conn)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return EXIT_CONFIG

    if getattr(args, "lookback_hours", None) is not None:
        config.lookback_hours = args.lookback_hours

    try:
        if args.command == "fetch":
            return cmd_fetch(sources, config, conn, args.source)
        if args.command == "report":
            return report_worker.run(sources, config, conn, dry_run=args.dry_run)
        if args.command == "discover":
            return discover_worker.run(
                sources, config, conn, dry_run=args.dry_run, backfill=args.backfill
            )
        if args.command == "inbox":
            drop_id = store.add_inbox_drop(conn, args.text)
            print(f"inbox drop #{drop_id} recorded; the next discover run will process it")
            return EXIT_OK
        if args.command == "curate":
            return curate_worker.run(sources, config, conn, dry_run=args.dry_run)
        if args.command == "candidates":
            return cmd_candidates(conn, args)
        if args.command == "quarantine":
            return cmd_quarantine(conn, args)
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
    rates = {
        r["source"]: (r["total"], r["noise"] or 0)
        for r in store.source_noise_rates(conn)
    }
    print(fetch_worker.health_table(sources, config, summary, noise_rates=rates))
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
        print(
            "\ndetails: cybersauce candidates show <id>"
            "  |  approve: cybersauce candidates approve <id>"
        )
        return EXIT_OK

    if args.candidates_command == "show":
        return cmd_candidates_show(conn, args.id)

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


def cmd_candidates_show(conn, candidate_id: int) -> int:
    import json

    cand = store.candidate_by_id(conn, candidate_id)
    if cand is None:
        print(f"error: no candidate with id {candidate_id}", file=sys.stderr)
        return EXIT_CONFIG

    print(f"#{cand['id']} [{cand['kind']}] {cand['handle']}")
    print(f"  url:        {cand['url']}")
    print(f"  status:     {cand['status']}")
    print(f"  first seen: {cand['first_seen']}")
    if cand["deferred_until"]:
        print(f"  deferred:   until {cand['deferred_until']}")
    if cand["verdict_reason"]:
        print(f"  verdict:    {cand['verdict_reason']}")

    if cand["metrics"]:
        m = json.loads(cand["metrics"])
        print("\nmetrics (last curate evaluation):")
        print(f"  posts evaluated:  {m.get('posts')}")
        print(f"  novelty rate:     {m.get('novelty_rate'):.0%}  (stories we did NOT already have)")
        print(f"  overlap rate:     {m.get('overlap_rate'):.0%}  (stories we already covered)")
        print(f"  scoop rate:       {m.get('scoop_rate'):.0%}  (of overlaps, published before we saw them)")
        print(f"  cadence:          {m.get('cadence_per_week')} posts/week")
        if m.get("quarantined_posts"):
            print(f"  quarantined:      {m['quarantined_posts']} post(s) refused by the screen")

    observations = store.candidate_observations(conn, cand["id"])
    if observations:
        print(f"\nevidence trail ({len(observations)} observation(s)):")
        for o in observations[:10]:
            print(f"  [{o['provenance']}] {o['evidence']} ({o['observed_at'][:10]})")
        if len(observations) > 10:
            print(f"  … and {len(observations) - 10} more")

    posts = store.candidate_items_by_status(conn, cand["id"], "vetted")
    if posts:
        print(f"\nsample posts ({len(posts)} screened; showing up to 10):")
        for p in posts[:10]:
            date = (p["published"] or "undated")[:10]
            print(f"  {date}  {p['title']}")
            print(f"            {p['link']}")

    if cand["status"] == "approved":
        print(f"\nconfirm with: cybersauce candidates approve {cand['id']}")
    return EXIT_OK


def cmd_quarantine(conn, args) -> int:
    from cybersauce import screen

    if args.quarantine_command == "list":
        entries = screen.quarantine_listing(conn)
        if not entries:
            print("nothing in quarantine")
            return EXIT_OK
        for e in entries:
            names = ", ".join(s["name"] for s in e["signals"]) or "(no signals)"
            print(
                f"Q{e['verdict_id']:<4} [{e['target_table']}] {e['label']}"
                f" — score {e['score']:.1f}; {names}"
            )
        print(
            "\ndetails: cybersauce quarantine show <id>"
            "  |  restore: cybersauce quarantine release <id>"
        )
        return EXIT_OK

    verdict = store.screen_verdict_by_id(conn, args.id)
    if verdict is None:
        print(f"error: no quarantine entry with id {args.id}", file=sys.stderr)
        return EXIT_CONFIG
    table, key = verdict["target_table"], verdict["target_key"]

    if args.quarantine_command == "show":
        import json

        print(f"Q{verdict['id']} [{table}] key={key}")
        print(f"  verdict:     {verdict['verdict']} (score {verdict['score']:.1f})")
        print(f"  screened at: {verdict['screened_at']}")
        for s in json.loads(verdict["signals"]):
            print(f"  signal: {s['name']} ({s['severity']}, weight {s['weight']})")
            print(f"          matched: {s['excerpt']!r}")
        for m in json.loads(verdict["engines"]):
            suffix = f" — ERROR: {m['error']}" if "error" in m else ""
            print(f"  engine: {m['engine']}{suffix}")
        _print_quarantined_content(conn, table, key)
        print(f"\nrestore with: cybersauce quarantine release {verdict['id']}")
        return EXIT_OK

    # release
    if not screen.release(conn, table, key):
        print(
            f"error: [{table}] {key} is not quarantined (already released?)",
            file=sys.stderr,
        )
        return EXIT_CONFIG
    print(f"released [{table}] {key} — it is vetted again")
    import json

    soft = [s for s in json.loads(verdict["signals"]) if s["severity"] == "soft"]
    if soft:
        print(
            "if this was a false positive, consider adding an allow pattern to"
            " config.yaml screen.heuristics.allow_patterns, e.g.:"
        )
        print(f"  - {soft[0]['excerpt']!r}")
    return EXIT_OK


def _print_quarantined_content(conn, table: str, key: str) -> None:
    if table == "items":
        row = conn.execute(
            "SELECT source, title, summary FROM items WHERE key = ?", (key,)
        ).fetchone()
        if row:
            print(f"\n  source:  {row['source']}\n  title:   {row['title']}")
            print(f"  summary: {row['summary'][:400]}")
    elif table == "observations":
        row = conn.execute(
            "SELECT handle, url, evidence FROM observations WHERE id = ?", (key,)
        ).fetchone()
        if row:
            print(f"\n  handle:   {row['handle']}\n  url:      {row['url']}")
            print(f"  evidence: {row['evidence'][:400]}")
    elif table == "candidate_items":
        row = conn.execute(
            "SELECT title, summary FROM candidate_items WHERE id = ?", (key,)
        ).fetchone()
        if row:
            print(f"\n  title:   {row['title']}\n  summary: {row['summary'][:400]}")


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
