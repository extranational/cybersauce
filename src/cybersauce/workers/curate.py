"""Curate worker: evaluate pending candidates against the vetted corpus and
produce verdicts. Accept means status='approved' — awaiting the human gate
(`cybersauce candidates approve <id>`), never live directly.
"""
from __future__ import annotations

import asyncio
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

import httpx

from cybersauce import fetchers, runlock, screen, store
from cybersauce.config import ConfigError, require_env
from cybersauce.curation import evaluate, verdict as verdict_mod
from cybersauce.models import Config, Item, Source
from cybersauce.pipeline import slack

EXIT_OK = 0
EXIT_CONFIG = 1
EXIT_LLM = 2
EXIT_SLACK = 3

DEFER_DAYS = 14


def _fetch_failure_verdict(exc: Exception) -> str:
    """Classify a history-fetch failure. Only clearly permanent failures
    reject terminally (a wrong reject can never be undone by the pipeline);
    anything plausibly transient — rate limits, server errors, timeouts,
    network blips — defers and retries in DEFER_DAYS."""
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if 400 <= code < 500 and code != 429:
            return "reject"  # gone / forbidden / not a real endpoint
        return "defer"  # 429 or 5xx: try again later
    if isinstance(exc, ValueError):
        return "reject"  # feed parse failure / malformed source
    return "defer"


async def _fetch_histories(
    queue: list[sqlite3.Row], config: Config
) -> dict[int, list[Item] | Exception]:
    results: dict[int, list[Item] | Exception] = {}
    async with fetchers.make_client() as client:
        async def one(cand: sqlite3.Row) -> None:
            try:
                results[cand["id"]] = await evaluate.fetch_history(cand, config, client)
            except Exception as e:
                results[cand["id"]] = e

        await asyncio.gather(*(one(c) for c in queue))
    return results


def _post_dict(row_or_item) -> dict:
    if isinstance(row_or_item, Item):
        return {
            "title": row_or_item.title,
            "link": row_or_item.link,
            "summary": row_or_item.summary,
            "published": row_or_item.published.isoformat()
            if row_or_item.published
            else None,
        }
    return {
        "title": row_or_item["title"],
        "link": row_or_item["link"],
        "summary": row_or_item["summary"],
        "published": row_or_item["published"],
    }


def run(
    sources: list[Source],
    config: Config,
    conn: sqlite3.Connection,
    dry_run: bool = False,
) -> int:
    if not runlock.acquire(conn, "curate"):
        print("another curate run in progress; exiting")
        return EXIT_OK
    try:
        return _run_locked(sources, config, conn, dry_run)
    finally:
        runlock.release(conn, "curate")


def _run_locked(
    sources: list[Source],
    config: Config,
    conn: sqlite3.Connection,
    dry_run: bool = False,
) -> int:
    max_per_run = int(config.curation.get("max_per_run", 10))
    queue = store.curation_queue(conn, max_per_run)
    if not queue:
        print("nothing pending curation")
        if not dry_run:
            store.record_run(conn, "curate", {"evaluated": 0})
        return EXIT_OK

    histories = asyncio.run(_fetch_histories(queue, config))

    history_days = int(config.curation.get("history_days", 30))
    corpus_cutoff = (
        datetime.now(timezone.utc) - timedelta(days=history_days)
    ).isoformat()
    corpus = store.select_vetted_since(conn, corpus_cutoff)
    template = verdict_mod.load_template(config.root)
    similarity = float(config.curation.get("title_similarity", 0.6))

    summary_lines: list[str] = []
    counts = {"approved": 0, "rejected": 0, "deferred": 0, "unparsed": 0}

    def apply(
        cand: sqlite3.Row, v: str, reason: str, metrics: evaluate.Metrics | None = None
    ) -> None:
        label = {"accept": "approved", "reject": "rejected", "defer": "deferred"}[v]
        counts[label] += 1
        m = metrics.as_dict() if metrics else None
        line = f"{label}: [{cand['kind']}] {cand['handle']} ({cand['url']}) — {reason}"
        if m:
            line += (
                f"\n    {m['posts']} posts, {m['novelty_rate']:.0%} novel,"
                f" {m['scoop_rate']:.0%} scooped, {m['cadence_per_week']}/wk"
                + (f", {m['quarantined_posts']} quarantined" if m["quarantined_posts"] else "")
            )
        if v == "accept":
            line += (
                f"\n    details: cybersauce candidates show {cand['id']}"
                f"\n    confirm: cybersauce candidates approve {cand['id']}"
            )
        summary_lines.append(line)
        print(line)
        if dry_run:
            return
        if v == "accept":
            store.set_candidate_verdict(conn, cand["id"], "approved", reason, metrics=m)
        elif v == "reject":
            store.set_candidate_verdict(conn, cand["id"], "rejected", reason, metrics=m)
        else:
            deferred_until = (
                datetime.now(timezone.utc) + timedelta(days=DEFER_DAYS)
            ).isoformat()
            store.set_candidate_verdict(
                conn, cand["id"], "pending", reason,
                deferred_until=deferred_until, metrics=m,
            )

    for cand in queue:
        history = histories[cand["id"]]
        if isinstance(history, Exception):
            # Unfetchable source: no LLM spend. Transient errors defer and
            # retry; only clearly permanent failures reject terminally.
            action = _fetch_failure_verdict(history)
            apply(cand, action, f"history fetch failed: {history}")
            continue

        if dry_run:
            posts = [_post_dict(i) for i in history]
            quarantined = 0
        else:
            # Stage history -> Screen(CandidateItems) before metrics or prompt
            store.prune_candidate_items(conn, cand["id"])
            ids = store.insert_raw_candidate_items(conn, cand["id"], history)
            screen.screen_candidate_items(conn, ids, config)
            vetted_rows = store.candidate_items_by_status(conn, cand["id"], "vetted")
            posts = [_post_dict(r) for r in vetted_rows]
            quarantined = len(
                store.candidate_items_by_status(conn, cand["id"], "quarantined")
            )

        metrics = evaluate.compute_metrics(posts, corpus, similarity, quarantined)
        observations = store.candidate_observations(conn, cand["id"])
        prompt = verdict_mod.build_prompt(
            template,
            cand,
            provenances=[o["provenance"] for o in observations],
            evidence=[o["evidence"] for o in observations],
            metrics=metrics,
            samples=posts,
            config=config,
        )
        if dry_run:
            print(f"[{cand['kind']}] {cand['handle']}: metrics {metrics.as_dict()}")

        try:
            result = verdict_mod.request_verdict(prompt, config)
        except ConfigError as e:
            print(f"config error: {e}", file=sys.stderr)
            return EXIT_CONFIG
        except Exception as e:
            # Unevaluated candidates stay pending for the next run
            print(f"LLM failure: {e}", file=sys.stderr)
            return EXIT_LLM
        if result is None:
            counts["unparsed"] += 1
            print(f"  ! unparseable verdict for {cand['handle']}; stays pending")
            continue
        apply(cand, result["verdict"], result["reason"], metrics)

    if dry_run:
        print("dry run: nothing persisted, nothing posted")
        return EXIT_OK

    store.record_run(conn, "curate", {"evaluated": len(queue), **counts})

    if summary_lines:
        text = "🧭 *CyberSauce curation* — " + ", ".join(
            f"{n} {label}" for label, n in counts.items() if n
        ) + "\n" + "\n".join(f"• {line}" for line in summary_lines)
        try:
            token = require_env("SLACK_BOT_TOKEN")
            slack.post(text, config.slack_channel, token)
        except ConfigError as e:
            print(f"config error: {e}", file=sys.stderr)
            return EXIT_CONFIG
        except Exception as e:
            print(f"Slack failure: {e}", file=sys.stderr)
            return EXIT_SLACK
    return EXIT_OK
