"""CyberSauce CLI.

Exit codes (for Hermes):
  0  success, or quiet period (nothing new / NO_RELEVANT_ITEMS)
  1  configuration error
  2  LLM failure
  3  Slack failure
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

from cybersauce import fetchers as fetchers_pkg
from cybersauce.config import ConfigError, load_config, load_sources, require_env
from cybersauce.models import Config, Source
from cybersauce.pipeline import dedupe, discovery, slack
from cybersauce.pipeline.synthesize import NO_RELEVANT_ITEMS, parse_response, synthesize
from cybersauce.report_context import build_context, load_template, render
from cybersauce.state import load_json, save_json, state_path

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
    run_p = sub.add_parser("run", help="full pipeline: fetch, dedupe, synthesize, post")
    run_p.add_argument("--dry-run", action="store_true", help="print instead of posting; persist nothing")
    fetch_p = sub.add_parser("fetch", help="fetch sources and print per-source item counts")
    fetch_p.add_argument("--source", help="fetch only the source with this name")
    args = parser.parse_args()

    load_dotenv(args.root / ".env")

    try:
        config = load_config(args.root)
        sources = load_sources(args.root)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return EXIT_CONFIG

    if args.command == "fetch":
        return cmd_fetch(sources, config, args.source)
    return cmd_run(sources, config, dry_run=args.dry_run)


def cmd_fetch(sources: list[Source], config: Config, only: str | None) -> int:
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

    items, errors = fetchers_pkg.fetch_all(sources, config)
    counts: dict[str, int] = {}
    for item in items:
        counts[item.source] = counts.get(item.source, 0) + 1
    failed = {e.split(":", 1)[0] for e in errors}
    for source in sources:
        if not source.enabled or (source.type == "nitter" and not config.nitter_enabled):
            status = "skipped (disabled)"
        elif source.name in failed:
            status = "ERROR"
        else:
            status = f"{counts.get(source.name, 0)} items"
        print(f"{source.name:45s} {status}")
    for error in errors:
        print(f"  ! {error}")
    print(f"\n{len(items)} items from {len(counts)} sources, {len(errors)} errors")
    return EXIT_OK


def cmd_run(sources: list[Source], config: Config, dry_run: bool) -> int:
    root = config.root
    # 1. Fetch
    items, errors = fetchers_pkg.fetch_all(sources, config)
    print(f"fetched {len(items)} items ({len(errors)} errors)")

    # 2. Dedupe
    cache = dedupe.load_seen_cache(root)
    new_items, pending_keys = dedupe.filter_new(items, cache)
    skipped = len(items) - len(new_items)
    print(f"{len(new_items)} new after dedupe ({skipped} already seen)")

    # 3. Discovery bookkeeping
    discovered = load_json(state_path(root, "discovered.json"), {})
    known_urls = {s.url.rstrip("/").lower() for s in sources if s.url} | {
        f"https://x.com/{s.extra['handle']}".lower()
        for s in sources
        if s.type == "nitter" and s.extra.get("handle")
    } | {
        f"https://www.reddit.com/r/{s.extra['subreddit']}".lower()
        for s in sources
        if s.type == "reddit" and s.extra.get("subreddit")
    }
    candidates = discovery.update_sightings(
        discovery.extract_candidates(new_items), discovered, known_urls
    )
    if candidates:
        print(f"{len(candidates)} candidate source(s) pending LLM review")

    if not new_items:
        print("quiet period: nothing new to report")
        if not dry_run:
            save_json(state_path(root, "discovered.json"), discovered)
            _write_last_run(root, items, new_items, errors, posted=0)
        return EXIT_OK

    # 4. Synthesize
    enabled_count = sum(
        1
        for s in sources
        if s.enabled and not (s.type == "nitter" and not config.nitter_enabled)
    )
    context = build_context(
        items=new_items,
        errors=errors,
        candidates=candidates,
        skipped_count=skipped,
        source_count=enabled_count,
        config=config,
        now=datetime.now(timezone.utc),
    )
    prompt = render(load_template(root), context)
    try:
        raw = synthesize(prompt, config)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    except Exception as e:
        print(f"LLM failure: {e}", file=sys.stderr)
        return EXIT_LLM
    report, verdicts = parse_response(raw)

    if dry_run:
        print("\n--- report (dry run, not posted) ---\n")
        print(report)
        if verdicts:
            print("\n--- verdicts ---")
            for v in verdicts:
                print(f"  {v.get('verdict', '?'):7s} {v.get('url', '')} — {v.get('reason', '')}")
        return EXIT_OK

    # 5. Post (skip on the quiet-period sentinel)
    posted = 0
    if report.strip() == NO_RELEVANT_ITEMS:
        print("quiet period: LLM found no relevant items")
    else:
        try:
            token = require_env("SLACK_BOT_TOKEN")
            posted = slack.post(report, config.slack_channel, token)
        except ConfigError as e:
            print(f"config error: {e}", file=sys.stderr)
            return EXIT_CONFIG
        except Exception as e:
            # Seen-cache not updated: these items will be retried next run
            print(f"Slack failure: {e}", file=sys.stderr)
            return EXIT_SLACK
        print(f"posted {posted} message(s) to {config.slack_channel}")

    # 6. Persist state only after a successful (or sentinel-quiet) run
    cache.update(pending_keys)
    save_json(state_path(root, "seen_cache.json"), cache)
    changes = discovery.apply_verdicts(verdicts, discovered, config.nitter_enabled)
    for line in changes:
        print(f"discovery: {line}")
    save_json(state_path(root, "discovered.json"), discovered)
    _write_last_run(root, items, new_items, errors, posted)
    return EXIT_OK


def _write_last_run(root: Path, items, new_items, errors, posted: int) -> None:
    save_json(
        state_path(root, "last_run.json"),
        {
            "at": datetime.now(timezone.utc).isoformat(),
            "fetched": len(items),
            "new": len(new_items),
            "errors": errors,
            "posted_messages": posted,
        },
    )


if __name__ == "__main__":
    sys.exit(main())
