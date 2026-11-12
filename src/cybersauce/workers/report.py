"""Report worker: turn vetted-but-unreported items into a Slack digest.

Chained in-process after Screen(Items) in the hourly `run`; also runs
standalone (`cybersauce report`) for manual digests and retries. Selection
is by database state, not "what this run fetched" — a failed report is
automatically retried on the next hourly run because nothing gets marked
reported on failure.
"""
from __future__ import annotations

import json
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cybersauce import runlock, store
from cybersauce.config import ConfigError, require_env
from cybersauce.models import Config, Source
from cybersauce.pipeline import mdx, mdx_body, pages, publish, slack
from cybersauce.pipeline.synthesize import NO_RELEVANT_ITEMS, clean_report, synthesize
from cybersauce.report_context import (
    build_assembly_context,
    build_envelope,
    format_timestamp,
    load_template,
)

EXIT_OK = 0
EXIT_CONFIG = 1
EXIT_LLM = 2
EXIT_SLACK = 3
EXIT_MDX = 4  # Slack already posted; items marked reported, digest not on the site


def record_enrichment_drops(conn: sqlite3.Connection, telemetry) -> int:
    """Persist enrichment screen drops as verdict rows.

    A crashed screener records an "error" key alongside the usual four
    (screen/__init__.py's _scan_row does the same: {"engine": name, "error":
    err}). Folding it into the engines metadata here keeps that one existing
    convention instead of inventing a second shape for the same fact.
    """
    for drop in telemetry.screen_drops:
        engine_meta = {"engine": "screen_text", "kind": drop["kind"]}
        if "error" in drop:
            engine_meta["error"] = drop["error"]
        store.insert_screen_verdict(
            conn,
            "enrich_material",
            drop["url"],
            "quarantined",
            drop["score"],
            drop["signals"],
            [engine_meta],
        )
    return len(telemetry.screen_drops)


def _suppress_recovered(cluster, fp, enrichment, block_candidates, conn):
    """Drop a post-enrichment re-coverage match from the render set, returning a
    `(fingerprint, headline, url)` backfill tuple when the matched story still
    lacks a source and this cluster found a (2-A-passing) primary — so the found
    document still attaches as a one-line source instead of republishing.

    The original_source_url is already recency-gated inside enrich_cluster, so
    a non-None value here has passed 2-A."""
    if cluster in block_candidates:
        block_candidates.remove(cluster)
    if enrichment.original_source_url and not store.story_has_source(conn, fp):
        return (fp, enrichment.headline, enrichment.original_source_url)
    return None


def _apply_recoverage_backstop(
    conn: sqlite3.Connection, config: Config, block_candidates: list,
    enrichments: dict, matched: dict, story_rows: list, thresholds,
    by_fingerprint: dict, sightings_index: dict, now: datetime,
) -> tuple[set[str], list[tuple[str, str, str]]]:
    """Post-enrichment re-coverage backstop (2-C). The pre-enrichment label
    match only had the drifted cluster slug to go on; the real headline and
    the chosen canonical URL catch a month-old repost that slipped past it,
    routed through the same update gate so a permitted material update still
    posts. Returns (keys to mark duplicate, source backfills for matched
    stories that still lack one); mutates block_candidates and matched."""
    from cybersauce.pipeline import stories

    recovered_keys: set[str] = set()
    recovered_backfills: list[tuple[str, str, str]] = []
    for cluster in list(block_candidates):
        enrichment = enrichments.get(cluster.label)
        if enrichment is None or cluster.label in matched:
            continue
        fp, keep_as_update = stories.recover_verdict(
            cluster, enrichment, story_rows, thresholds, sightings_index,
            by_fingerprint, now,
            cooldown_hours=config.triage.update_cooldown_hours,
            max_reports=config.triage.update_max_reports,
        )
        if not fp:
            continue
        matched[cluster.label] = fp
        cluster.is_duplicate = True
        if keep_as_update:
            continue  # permitted material update: keep it, recorded under fp
        recovered_keys.update(cluster.keys)
        backfill = _suppress_recovered(
            cluster, fp, enrichment, block_candidates, conn)
        if backfill is not None:
            recovered_backfills.append(backfill)
    return recovered_keys, recovered_backfills


def _collect_backfills(
    conn: sqlite3.Connection, config: Config, duplicates: list,
    matched: dict, published_urls: set, telemetry,
) -> list[tuple[str, str, str]]:
    """A suppressed outlet is still worth reading for one thing: a primary
    document the published story never got. Enrich just that cluster, take
    the source, and emit a single line instead of republishing the story."""
    import httpx

    from cybersauce.pipeline import enrich

    backfills: list[tuple[str, str, str]] = []
    if not config.enrichment.enabled:
        return backfills
    with httpx.Client(follow_redirects=True,
                      headers={"User-Agent": "cybersauce/0.3 (+rss digest bot)"}
                      ) as client:
        for cluster in duplicates:
            fp = matched.get(cluster.label)
            if fp is None or store.story_has_source(conn, fp):
                continue
            found = enrich.enrich_cluster(
                cluster, config, client, published_urls, telemetry=telemetry)
            if found is None or not found.original_source_url:
                continue
            backfills.append((fp, found.headline, found.original_source_url))
    return backfills


def _load_rows(
    conn: sqlite3.Connection, config: Config, now: datetime, dry_run: bool
) -> tuple[list[dict], int]:
    """This run's batch: vetted+pending rows in the freshness window as
    mutable dicts, plus the expired count. Title hygiene is applied here and
    persisted (so it never re-runs) — sqlite3.Row is immutable, and writing
    the clean title only to the database left the rest of this run using the
    placeholder while the item was already reported by the next one."""
    from cybersauce.pipeline import triage

    rows_ro, expired = store.select_report_rows(
        conn, config.report_freshness_hours, now=now, expire=not dry_run
    )
    rows = [dict(row) for row in rows_ro]
    for row in rows:
        clean = triage.sanitize_title(
            row["title"], row["summary"] or "", row["link"])
        if clean == row["title"]:
            continue
        row["title"] = clean
        if not dry_run:
            with conn:
                conn.execute(
                    "UPDATE items SET title=? WHERE key=?", (clean, row["key"])
                )
    return rows, expired


def _triage_rows(
    conn: sqlite3.Connection, rows: list[dict], story_rows: list,
    config: Config, dry_run: bool,
) -> dict:
    """Triage results for every row: one LLM pass over untriaged rows
    (persisted unless dry_run), previously triaged rows rehydrated from their
    columns. Raises ConfigError; the caller maps it to EXIT_CONFIG."""
    from cybersauce.pipeline import triage

    untriaged = set(store.untriaged_keys(conn, [r["key"] for r in rows]))
    results: dict[str, triage.TriageResult] = {}
    if config.triage.enabled and untriaged:
        fresh = triage.run_triage(
            [r for r in rows if r["key"] in untriaged], story_rows, config
        )
        if not dry_run:
            for key, tr in fresh.items():
                store.set_triage(
                    conn, key, tr.impact, tr.cve_ids, tr.cluster, tr.kind,
                    json.dumps(tr.__dict__),
                )
        results.update(fresh)
    for row in rows:  # previously triaged rows come back from their columns
        if row["key"] not in results and row["impact"] is not None:
            stored = json.loads(row["triage_json"] or "{}")
            results[row["key"]] = (
                triage.TriageResult(**stored) if stored
                else triage.TriageResult(
                    impact=row["impact"], cve_ids=json.loads(row["cve_ids"]),
                    cluster=row["cluster"] or row["title"],
                    kind=row["kind"] or "research",
                )
            )
    return results


def _thresholds(config: Config):
    from cybersauce.pipeline import stories

    return stories.Thresholds(
        narrative=config.triage.duplicate_similarity,
        mixed=config.triage.duplicate_similarity_mixed,
        cve_overlap=config.triage.duplicate_cve_overlap,
    )


def _mark_recoverage(
    clusters: list, story_rows: list, thresholds, by_fingerprint: dict,
    config: Config, now: datetime,
) -> dict[str, str]:
    """Deterministic re-coverage check against published-story memory.

    The LLM's duplicate_of call is the only other cross-run defense and it
    fires on well under 1% of items, so the same story republishes hours
    later under a slightly reworded label; matching on the label and the
    published headline catches that drift. Returns label -> fingerprint of
    the story each matching cluster re-covers, so a repeat is recorded
    against the original row rather than minting an alias. Mutates clusters:
    sets is_duplicate, and downgrades is_update outside the update budget —
    an update is a bounded exception to suppression, not a way around it."""
    from cybersauce.pipeline import stories

    matched: dict[str, str] = {}
    for cluster in clusters:
        fp = stories.match_published(
            cluster.label, cluster.cve_ids, story_rows, thresholds,
            headline=stories.cluster_headline(cluster),
        )
        # The model's own call is an exact fingerprint, so prefer it when the
        # deterministic pass found nothing.
        fp = fp or (
            cluster.duplicate_of
            if cluster.duplicate_of in by_fingerprint else None
        )
        if fp:
            cluster.is_duplicate = True
            matched[cluster.label] = fp
        if cluster.is_update and not stories.update_allowed(
            by_fingerprint.get(fp) if fp else None, now,
            cooldown_hours=config.triage.update_cooldown_hours,
            max_reports=config.triage.update_max_reports,
        ):
            cluster.is_update = False
    return matched


def _select_cve_rows(rows: list, results: dict, verdict) -> list:
    """Rows the CVE roundup may consider. Mid-tier CVE records live only in
    the code-built roundup, never as story blocks; a breaking-tier CVE
    cluster still gets a block, so its rows are kept out of the roundup to
    avoid a duplicate entry. Rows the discard or duplicates verdicts
    rejected must not reappear here: they get their own dispositions, which
    mark_reported would otherwise overwrite."""
    excluded = (
        {k for c in verdict.breaking for k in c.keys}
        | {k for c in verdict.discard for k in c.keys}
        | {k for c in verdict.duplicates for k in c.keys}
    )
    return [
        r for r in rows
        if results.get(r["key"]) and results[r["key"]].kind == "cve"
        and r["key"] not in excluded
    ]


def _published_keys(
    publish_list: list, cve_rows: list, recovered_keys: set, floor_verdict
) -> list[str]:
    """Keys to mark reported: every published cluster's non-CVE rows (CVE
    rows answer to the CVSS floor, not the impact band; rows the backstop
    recovered as re-coverage keep their duplicate disposition), plus the
    floor's cleared CVE rows."""
    cve_row_keys = {r["key"] for r in cve_rows}
    return [
        k for c in publish_list for k in c.keys
        if k not in cve_row_keys and k not in recovered_keys
    ] + list(floor_verdict.publish_keys)


@dataclass
class CveStage:
    """The CVE roundup and everything the orchestrator needs from it."""
    floor_verdict: "cve.FloorVerdict"
    roundup: str
    top_headline: str | None
    published_midtier_clusters: list


def _build_cve_stage(
    conn: sqlite3.Connection, cve_rows: list, results: dict, verdict,
    config: Config, now: datetime,
) -> CveStage:
    """NVD lookup, CVSS floor, deterministic roundup text, and the mid-tier
    CVE clusters that actually published. Such a cluster never renders as a
    story block, but it still *publishes* when a row clears the floor, and
    record_published must be told about every cluster that published or
    cross-run duplicate suppression and story_links silently stop covering
    those links. Held clusters — any row still awaiting a score — stay out:
    record_published fingerprints the cluster's full CVE-id union, so even
    one published sibling would fingerprint the held row's id, and on the
    next run the held row would match that fingerprint and be suppressed
    forever without ever having been published."""
    import httpx

    from cybersauce.pipeline import cve

    all_ids = [c for r in cve_rows for c in results[r["key"]].cve_ids]
    with httpx.Client() as nvd_client:
        cvss_map = cve.lookup(conn, all_ids, config, nvd_client, now=now)
    # nvd_enabled: false disables the gate rather than emptying the section.
    floor = config.publishing.cve_cvss_floor
    if not config.enrichment.nvd_enabled:
        floor = None
    floor_verdict = cve.apply_floor(cve_rows, results, cvss_map, floor)
    published_cve_keys = set(floor_verdict.publish_keys)
    roundup_entries = [
        e for e in cve.entries_from_items(
            [r for r in cve_rows if r["key"] in published_cve_keys],
            results, cvss_map)
        if e.cve_id in floor_verdict.allowed_ids
    ]
    held = set(floor_verdict.hold_keys)
    published_midtier = [
        c for c in verdict.midtier
        if c.kind == "cve" and published_cve_keys.intersection(c.keys)
        and not held.intersection(c.keys)
    ]
    return CveStage(
        floor_verdict=floor_verdict,
        roundup=cve.build_roundup(roundup_entries),
        # A CVE-roundup-only digest has no story block for the MDX title to
        # borrow; the top CVE's headline is the deterministic fallback.
        top_headline=cve.top_headline(roundup_entries),
        published_midtier_clusters=published_midtier,
    )


def _render_report(
    verdict, block_candidates: list, enrichments: dict,
    backfills: list[tuple[str, str, str]], cve_roundup: str,
    sources: list[Source], config: Config, now: datetime,
) -> str:
    """Render story blocks and one-liners, assemble via the LLM, and
    re-sanitize. sanitize_links is the last deterministic gate: the blocks
    were escaped at render time, but the assembly LLM sits between render and
    Slack, so every link token in its output is re-verified before the report
    reaches Slack or feeds the MDX digest. Raises on config/LLM failure; the
    caller maps exceptions to exit codes."""
    from cybersauce.pipeline import render

    enriched_labels = set(enrichments)
    story_blocks = [
        render.section_tag(c.kind, False) + "\n"
        + render.story_block(c, enrichments.get(c.label))
        for c in block_candidates
        if c.label in enriched_labels or c in verdict.breaking
    ]
    one_liners = [
        render.section_tag(c.kind, c.low_coverage) + " " + render.one_liner(c)
        for c in verdict.midtier
        if c.label not in enriched_labels and c.kind != "cve"
    ]
    one_liners += [
        render.section_tag("advisory", False) + " " + line
        for line in (render.source_backfill_line(h, u) for _, h, u in backfills)
        if line
    ]
    enabled_count = sum(
        1 for s in sources
        if s.enabled and not (s.type == "nitter" and not config.nitter_enabled)
    )
    context = build_assembly_context(
        story_blocks, one_liners, cve_roundup,
        format_timestamp(now, config.timezone), str(enabled_count),
    )
    prompt = build_envelope(
        load_template(config.root), context,
        untrusted={"story_blocks", "roundup_lines", "cve_roundup"},
    )
    return render.sanitize_links(
        render.strip_placeholder_sections(
            render.strip_section_tags(clean_report(synthesize(prompt, config)))
        )
    )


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
    from cybersauce.pipeline import enrich, policy, stories, triage

    now = datetime.now(timezone.utc)
    cve_expired_unscored = store.count_expiring_cve(
        conn, config.report_freshness_hours, now)
    rows, expired = _load_rows(conn, config, now, dry_run)
    if expired:
        print(f"expired {expired} stale pending item(s)")

    if not rows:
        print("quiet period: nothing new to report")
        if not dry_run:
            store.record_run(conn, "report", {
                "items": 0, "posted_messages": 0,
                "cve_expired_unscored": cve_expired_unscored,
            })
        return EXIT_OK

    # -- triage (persisted; only untriaged rows pay for an LLM call) --------
    story_rows = store.story_index(conn)
    try:
        results = _triage_rows(conn, rows, story_rows, config, dry_run)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return EXIT_CONFIG

    clusters = triage.build_clusters(rows, results)

    thresholds = _thresholds(config)
    by_fingerprint = {r["fingerprint"]: r for r in story_rows}
    matched = _mark_recoverage(
        clusters, story_rows, thresholds, by_fingerprint, config, now)

    verdict = policy.partition(clusters, config)

    if not dry_run:
        store.set_disposition(conn, [k for c in verdict.duplicates for k in c.keys], "duplicate")
        store.set_disposition(conn, [k for c in verdict.discard for k in c.keys], "low_impact")

    # Every run posts the full digest: breaking + mid-tier + CVE roundup.
    # Clusters that render something: breaking blocks plus mid-tier one-liners.
    # Mid-tier CVE clusters render only through the code-built roundup, so they
    # are excluded here and governed solely by the floor gate below.
    renderable = verdict.breaking + [c for c in verdict.midtier if c.kind != "cve"]
    # Every cluster the policy published, used only for dispositions. Mixed-kind
    # clusters keep their non-CVE rows here; their CVE rows are removed when
    # published_keys is built, because the floor decides those, not the band.
    publish_list = verdict.breaking + verdict.midtier
    cve_rows = _select_cve_rows(rows, results, verdict)
    if not publish_list and not cve_rows:
        print("quiet period: nothing cleared the publish bar")
        if not dry_run:
            store.record_run(conn, "report", {
                "items": len(rows), "posted_messages": 0,
                "cve_expired_unscored": cve_expired_unscored,
            })
        return EXIT_OK

    telemetry = enrich.EnrichTelemetry()
    # -- enrichment (best-effort; top max_stories_per_section per section, by impact)
    published_urls = store.published_urls(conn)
    block_candidates = renderable
    enrichments = enrich.enrich_clusters(
        block_candidates, config, published_urls, telemetry=telemetry)

    # -- post-enrichment re-coverage backstop (2-C) -------------------------
    sightings_index = store.sightings_host_index(conn)
    recovered_keys, recovered_backfills = _apply_recoverage_backstop(
        conn, config, block_candidates, enrichments, matched, story_rows,
        thresholds, by_fingerprint, sightings_index, now)
    if recovered_keys and not dry_run:
        store.set_disposition(conn, list(recovered_keys), "duplicate")

    # -- CVE roundup --------------------------------------------------------
    cve_stage = _build_cve_stage(conn, cve_rows, results, verdict, config, now)
    floor_verdict = cve_stage.floor_verdict
    if not dry_run:
        store.set_disposition(conn, floor_verdict.below_floor_keys, "below_floor")
    cve_roundup = cve_stage.roundup
    top_cve_headline = cve_stage.top_headline
    published_midtier_cve_clusters = cve_stage.published_midtier_clusters

    if not renderable and not floor_verdict.publish_keys:
        print("quiet period: nothing cleared the publish bar")
        if not dry_run:
            store.record_run(conn, "report", {
                "items": len(rows), "posted_messages": 0,
                "cve_held_unscored": len(floor_verdict.hold_keys),
                "cve_below_floor": len(floor_verdict.below_floor_keys),
                "cve_expired_unscored": cve_expired_unscored,
            })
        return EXIT_OK

    # Deferred until after the quiet-period return above: these are live HTTP
    # fetches, and the rows behind a backfill were already marked 'duplicate'
    # earlier in this function, so select_report_rows will never surface them
    # again — computing this before a run that ends up not rendering would
    # discard the backfill for good, not just defer it.
    backfills: list[tuple[str, str, str]] = []
    if not dry_run:
        backfills = _collect_backfills(
            conn, config, verdict.duplicates, matched, published_urls,
            telemetry)
        # The 2-C backstop already enriched its matches, so their primaries
        # attach here without a second fetch.
        backfills.extend(recovered_backfills)

    # -- render + assemble --------------------------------------------------
    try:
        report = _render_report(
            verdict, block_candidates, enrichments, backfills, cve_roundup,
            sources, config, now)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return EXIT_CONFIG
    except Exception as e:
        print(f"LLM failure: {e}", file=sys.stderr)
        return EXIT_LLM
    if not report or report.strip() == NO_RELEVANT_ITEMS:
        report = NO_RELEVANT_ITEMS

    published_keys = _published_keys(
        publish_list, cve_rows, recovered_keys, floor_verdict)

    if dry_run:
        print("\n--- report (dry run, not posted) ---\n")
        print(report)
        if config.mdx.get("enabled") and report.strip() != NO_RELEVANT_ITEMS:
            try:
                content = _build_mdx_content(
                    report, config, mdx.date_iso_for(now), top_cve_headline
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
        mdx_file, mdx_error = _publish_mdx(report, config, now, top_cve_headline)
        stories.record_published(
            conn, renderable + published_midtier_cve_clusters, enrichments,
            matched=matched)
        for fp, _headline, url in backfills:
            store.record_story_links(conn, fp, [(url, "original")])
        store.prune_stories(conn, config.stories_retention_days)
        store.prune_story_links(conn, config.stories_retention_days)
        # 90 days, not stories_retention_days: a sighting's value is
        # cumulative, unlike a story link, which is worthless once stale.
        store.prune_sightings(conn, config.items_retention_days)

    store.mark_reported(conn, published_keys)
    summary = {
        "items": len(rows),
        "posted_messages": posted,
        "breaking": len(verdict.breaking),
        "midtier": len(verdict.midtier),
        "duplicates": len(verdict.duplicates),
        "discarded": len(verdict.discard),
        "cve_published": len(floor_verdict.publish_keys),
        "cve_held_unscored": len(floor_verdict.hold_keys),
        "cve_below_floor": len(floor_verdict.below_floor_keys),
        "cve_expired_unscored": cve_expired_unscored,
        "stories_with_source": sum(
            1 for e in enrichments.values() if e.original_source_url),
        "stories_without_source": sum(
            1 for e in enrichments.values() if not e.original_source_url),
        **_source_rate_summary(block_candidates, enrichments, config),
        "source_backfills": len(backfills),
        "fetch_failures": dict(telemetry.fetch_failures),
        "screen_drops": record_enrichment_drops(conn, telemetry),
    }
    if config.mdx.get("enabled"):
        summary["mdx_file"] = mdx_file
        summary["mdx_error"] = mdx_error
    store.record_run(conn, "report", summary)
    return EXIT_MDX if mdx_error else EXIT_OK


def _source_rate_summary(clusters: list, enrichments: dict, config) -> dict:
    """With/without-source counts split by CVE vs non-CVE, plus rates, floors,
    and a breach flag.

    The blended `stories_with_source` counted 415 with / 317 without across 576
    runs while the two populations underneath it differed by more than 2x, and
    CVE volume dominates the mix. An average of those cannot move far enough to
    alarm, which is how six source-first spec violations shipped unnoticed for a
    month. Splitting is what makes an expected value attachable at all.

    `clusters` is `block_candidates`, the list enrichment ran over, so the CVE
    roundup's mid-tier clusters are absent by construction -- no filtering
    needed here, unlike the historical ledger (scripts/source_funnel.py).

    Pure arithmetic over data already in memory: this cannot raise and cannot
    change what publishes.
    """
    buckets = {"cve": [0, 0], "noncve": [0, 0]}   # [with, without]
    for cluster in clusters:
        enrichment = enrichments.get(cluster.label)
        if enrichment is None:
            continue
        bucket = buckets["cve" if cluster.cve_ids else "noncve"]
        bucket[0 if enrichment.original_source_url else 1] += 1

    def rate(pair: list[int]) -> float | None:
        """None for an empty bucket: a rate that does not exist is not a miss."""
        total = pair[0] + pair[1]
        return pair[0] / total if total else None

    cve_rate, noncve_rate = rate(buckets["cve"]), rate(buckets["noncve"])
    floor_cve = config.enrichment.source_rate_floor_cve
    floor_noncve = config.enrichment.source_rate_floor_noncve
    return {
        "stories_with_source_cve": buckets["cve"][0],
        "stories_without_source_cve": buckets["cve"][1],
        "stories_with_source_noncve": buckets["noncve"][0],
        "stories_without_source_noncve": buckets["noncve"][1],
        "cve_source_rate": cve_rate,
        "noncve_source_rate": noncve_rate,
        "source_rate_floor_cve": floor_cve,
        "source_rate_floor_noncve": floor_noncve,
        "source_floor_breach": ((cve_rate is not None and cve_rate < floor_cve)
                                or (noncve_rate is not None
                                    and noncve_rate < floor_noncve)),
    }


# One retry: a malformed frontmatter (dropped delimiter, invalid YAML) is
# usually a transient LLM slip, and synthesize samples at temperature>0, so a
# fresh draw generally clears it. The body is rendered deterministically, so
# only the frontmatter is re-generated. Deliberately not repaired in place:
# reconstructing a truncated frontmatter would launder half-written content
# past the gate that protects the site build (see the design discussion).
MDX_MAX_ATTEMPTS = 2


def _build_mdx_content(
    report_text: str, config: Config, date_iso: str, fallback_title: str | None = None
) -> str:
    """Generate frontmatter (LLM) + render body (deterministic) + validate into
    the final MDX file, retrying frontmatter generation once on a validation
    failure. Returns the validated content or raises the last error. Shared by
    the dry-run preview and the real publish so a dry run predicts the publish."""
    body = mdx_body.render_body(report_text)
    last_error: mdx.MdxValidationError | None = None
    for _ in range(MDX_MAX_ATTEMPTS):
        front = mdx.repair_frontmatter(
            mdx.strip_fences(mdx.generate_frontmatter(report_text, config, date_iso)),
            report_text,
            fallback_title=fallback_title,
        )
        try:
            front = mdx.rewrite_title(front, report_text, config)
            return mdx.validate(front + "\n\n" + body, date_iso, report_text)
        except mdx.MdxValidationError as e:
            last_error = e
    raise last_error


def _publish_mdx(
    report_text: str, config: Config, now: datetime, fallback_title: str | None = None
) -> tuple[str | None, str | None]:
    """Generate, validate, and push the MDX digest for a just-posted report.
    Returns (filename, None) on success, (None, error) on failure, and
    (None, None) when disabled. Never raises: Slack already succeeded, so the
    caller must still mark the batch reported."""
    if not config.mdx.get("enabled"):
        return None, None
    try:
        content = _build_mdx_content(
            report_text, config, mdx.date_iso_for(now), fallback_title
        )
        filename = mdx.filename_for(now)
        site_repo = (config.root / config.mdx.get("site_repo", "../site")).resolve()
        content_dir = Path(config.mdx.get("content_dir", "content/digests"))
        branch = config.mdx.get("branch", "main")
        verify = pages.VerifySpec.from_config(config.mdx.get("verify") or {})
        path = publish.publish(
            content, filename, site_repo, filename.removesuffix(".mdx"),
            content_dir=content_dir, branch=branch, verify=verify,
        )
    except Exception as e:
        print(f"MDX publish failure: {e}", file=sys.stderr)
        return None, str(e)[:500]
    print(f"published {path}")
    return filename, None
