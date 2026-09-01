"""What the source funnel actually produces, measured against the live code.

Reporting only, and read-only against the database. This is the baseline the
2026-08-03 source-first spec never had a return path for: it ran its corpus
measurement once, at design time, and the built system was never re-checked
against it.

Usage: .venv/Scripts/python.exe scripts/source_funnel.py [--db state/cybersauce.db]
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cybersauce.pipeline import enrich, sourcing  # noqa: E402

# Stages in funnel order. Each is a subset of the one before it, so the counts
# read as a survival curve and any inversion is a bug in the measurement.
STAGES = ["items", "with_anchor", "off_host", "attributed",
          "corroborated", "domain_match"]


def was_enriched(headline: str, item_titles: set[str]) -> bool:
    """True when a recorded story went through enrichment.

    `cluster_headline` prefers `enrichment.headline` and falls back to the row
    title only when no enrichment exists (stories.py:302), so a headline equal
    to a stored item title means no enrichment ran. This is how the CVE roundup's
    mid-tier clusters — recorded by `record_published` alongside enriched
    stories, but never enriched — are told apart from real stories.

    The marker never references source presence, so it cannot bias the rate it
    is used to compute. An independent marker corroborates it exactly:
    `record_sightings` fires only for an enriched cluster (stories.py:363), and
    across all 887 CVE stories in the 2026-08-31 corpus every one of the 65
    carrying discovery_sightings has a non-title headline, and none of the 728
    with a title headline carries any.
    """
    return (headline or "").strip() not in item_titles


def funnel(rows) -> dict[str, int]:
    """Stage-by-stage survival of stored items through the source gates.

    Runs the REAL `enrich._text_and_links` and `sourcing.source_candidates`.
    A script measuring its own copy of the gates would report on code that
    does not ship, which is the failure this whole exercise exists to close.

    Note what this measures: the gates applied to STORED feed html, which is
    what the 2026-08-03 spec measured. Since 2026-08-31 production reads this
    channel too (enrich._feed_attributions), so this is no longer a
    counterfactual -- it is a measurement of a live input.
    """
    counts = dict.fromkeys(STAGES, 0)
    for row in rows:
        counts["items"] += 1
        base = row["link"] or "https://unknown.invalid/"
        try:
            _, links = enrich._text_and_links(row["raw_html"], base)
        except Exception:
            continue
        if not links:
            continue
        counts["with_anchor"] += 1
        if not any(l.url and not sourcing.same_site(base, l.url) for l in links):
            continue
        counts["off_host"] += 1
        candidates = sourcing.source_candidates(base, links)
        if not candidates:
            continue
        counts["attributed"] += 1
        if any(c.corroborated for c in candidates):
            counts["corroborated"] += 1
        if any(c.domain_match for c in candidates):
            counts["domain_match"] += 1
    return counts


BUCKETS = ("CVE", "non-CVE")


def published_split(stories, roles: dict[str, set[str]],
                    item_titles: set[str]) -> dict:
    """With/without-source counts by CVE vs non-CVE, raw and roundup-filtered.

    Both are reported and neither is silently substituted for the other: the
    filter rests on a proxy (`was_enriched`), and a proxy that quietly replaced
    the raw number would be the same kind of unexamined metric this script
    exists to retire.
    """
    out = {view: {b: {"with": 0, "without": 0} for b in BUCKETS}
           for view in ("raw", "filtered")}
    for story in stories:
        bucket = "CVE" if json.loads(story["cve_ids"] or "[]") else "non-CVE"
        key = "with" if "original" in roles.get(story["fingerprint"], set()) else "without"
        out["raw"][bucket][key] += 1
        if was_enriched(story["headline"], item_titles):
            out["filtered"][bucket][key] += 1
    return out


def rate(counts: dict[str, int]) -> float | None:
    """Share carrying a source, or None for an empty bucket (not a breach)."""
    total = counts["with"] + counts["without"]
    return counts["with"] / total if total else None


FIXTURE = ROOT / "tests" / "fixtures" / "source_funnel_corpus.jsonl"

# Deliberately uncapped, unlike scripts/extract_replay_sample.py. Truncating
# raw_html at 20,000 chars was tried and rejected: it cut citation links off
# the end of long articles and cost 3 of 28 domain matches, 2 of 39 attributed
# candidates. A fixture that silently understates the funnel by 11% makes the
# floors softer than reality, which is the failure this baseline exists to
# prevent. The extra ~1 MB is worth an exact reproduction.


def load_fixture(path: Path = FIXTURE) -> list[dict]:
    """The frozen corpus slice the floors are asserted against."""
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def connect(db: str) -> sqlite3.Connection:
    """Read-only URI: this script only ever SELECTs, but it runs against the
    live production database, so make writing impossible by accident."""
    path = Path(db)
    if not path.exists():
        raise SystemExit(f"no database at {path} (pass --db)")
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def corpus_rows(conn) -> list[dict]:
    """Every stored item carrying raw_html — the population the 2026-08-03
    spec measured, at today's size."""
    return [{"key": r["key"], "link": r["link"], "source": r["source"],
             "cve_ids": r["cve_ids"], "raw_html": r["raw_html"]}
            for r in conn.execute(
                "SELECT key, link, source, cve_ids, raw_html FROM items "
                "WHERE raw_html <> ''")]


def ledger(conn):
    """(stories, roles by fingerprint, every stored item title)."""
    stories = [dict(r) for r in conn.execute(
        "SELECT fingerprint, cve_ids, headline FROM stories")]
    roles: dict[str, set[str]] = {}
    for row in conn.execute("SELECT fingerprint, role FROM story_links"):
        roles.setdefault(row["fingerprint"], set()).add(row["role"])
    titles = {(r[0] or "").strip() for r in conn.execute("SELECT title FROM items")}
    return stories, roles, titles


def freeze(rows: list[dict], path: Path = FIXTURE) -> int:
    """Write the anchor-bearing slice of the corpus as the floor test's input.

    Only anchor-bearing items: an item with no anchor cannot produce a
    candidate, so it would add weight to the fixture without adding a
    measurable stage. Uniform random sampling was rejected — survivors are 39
    in 12,001 (0.3%), so a 1,500-item slice would hold about five and the floor
    would be noise rather than a baseline.
    """
    kept = 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            if "<a " not in row["raw_html"].lower():
                continue
            handle.write(json.dumps(row) + "\n")
            kept += 1
    return kept


def _pct(part: int, whole: int) -> str:
    return f"{part / whole * 100:5.1f}%" if whole else "    - "


def report(conn) -> None:
    rows = corpus_rows(conn)
    counts = funnel(rows)

    print("SOURCE FUNNEL - stored raw_html through the live gates")
    print("  Production reads this channel since 2026-08-31")
    print("  (enrich._feed_attributions). Until then these gates ran only on")
    print("  FETCHED pages and this column was measured but never used.")
    print("  Live reach is far narrower than these totals: only rows in")
    print("  clusters that reach enrichment are mined, and 848 of 7,655")
    print("  clusters ever did. See CITATION CHANNEL below for the real yield.")
    print()
    previous = None
    for stage in STAGES:
        n = counts[stage]
        kill = "" if previous is None else f"  kill {_pct(previous - n, previous)}"
        print(f"  {stage:<14} {n:>7,}{kill}")
        previous = n
    print()
    print("  spec 2026-08-03: 911 items, 176 anchor-bearing, 40 surviving.")
    print(f"  now: {counts['items']:,} items, {counts['with_anchor']:,} "
          f"anchor-bearing, {counts['attributed']} surviving.")
    print()

    stories, roles, titles = ledger(conn)
    split = published_split(stories, roles, titles)
    print("PUBLISHED STORIES - with/without an original source")
    print("  'filtered' excludes roundup-only stories, which are recorded")
    print("  beside enriched ones but never reach enrichment.")
    print()
    print(f"  {'view':<10}{'bucket':<10}{'with':>7}{'without':>9}{'rate':>8}")
    for view in ("raw", "filtered"):
        for bucket in BUCKETS:
            c = split[view][bucket]
            r = rate(c)
            print(f"  {view:<10}{bucket:<10}{c['with']:>7}{c['without']:>9}"
                  f"{'    -  ' if r is None else f'{r * 100:7.1f}%'}")
    print()

    runs = with_source = without_source = 0
    for (blob,) in conn.execute("SELECT summary FROM runs WHERE kind = 'report'"):
        data = json.loads(blob)
        runs += 1
        with_source += data.get("stories_with_source", 0)
        without_source += data.get("stories_without_source", 0)
    total = with_source + without_source
    print(f"RUN SUMMARIES - {runs} report runs")
    print(f"  stories_with_source {with_source}, without {without_source}"
          f"  ({_pct(with_source, total)} blended)")
    print("  The blended figure averages two populations that differ by more")
    print("  than 2x and is dominated by CVE volume, which is why it never")
    print("  moved enough to alarm. Its denominator is per-run enriched")
    print("  clusters; the ledger above counts distinct stories ever recorded.")
    print()

    ch = citation_channel(conn)
    matched = ch["zero"] - ch["unmatched"]
    print("CITATION CHANNEL - what feed mining reaches")
    print(f"  enriched stories {ch['enriched']}, of which {ch['cited']} harvested")
    print(f"  a citation and {ch['zero']} harvested none ("
          f"{_pct(ch['cited'], ch['enriched'])} harvest rate).")
    print()
    print(f"  of the {ch['zero']} zero-citation stories:")
    print(f"    {ch['unmatched']:>5} could not be matched back to their items")
    print(f"    {ch['gains']:>5} gain an attributed candidate from feed mining"
          f"  {_pct(ch['gains'], matched)} of {matched} matched")
    print(f"    {ch['gains_domain']:>5} of those are domain-corroborated -- the only")
    print("          strength the R6 deterministic fallback may pick unreviewed")
    print()
    print("  C3 only. The fetch-ordering and re-read changes (C1/C2) alter what")
    print("  the network returns and cannot be priced against a stored corpus.")


def citation_channel(conn) -> dict:
    """How many enriched stories that harvested NO citation gain one from feed
    mining alone.

    The question the 2026-08-31 input-coverage change has to answer: 601 of 848
    enriched stories harvested zero citations, and a citation is what predicts
    a source (87.0% with, 39.3% without). C3 opens the feed channel; this
    counts who it reaches.

    Runs the REAL enrich._feed_attributions over each story's own items, for
    the same reason funnel() runs the real gates: a script measuring its own
    copy reports on code that does not ship.

    Scope, stated rather than hidden: only the C3 effect is computable here.
    C1 (fetch ordering) and C2 (re-reading published pages) change which pages
    come back from the network, so no offline corpus can price them.

    Stories are matched to their items through items.cluster, rebuilding the
    fingerprint the way stories.fingerprint does. The join is loose in two
    ways, both stated rather than absorbed:

      - It misses. The label is LLM-written and drifts between runs, so some
        stories match no cluster. Counted and printed as `unmatched`, never
        folded into the denominator.
      - It over-collects. `grouped` keys on items.cluster across ALL runs, so
        a matched cluster can carry rows ingested after the story was
        enriched, and a fingerprint collision silently keeps the last cluster.
        Both bias `gains` upward by an amount this script cannot bound, so
        read it as a ceiling, not a point estimate.
    """
    from cybersauce.pipeline.stories import fingerprint
    from cybersauce.pipeline.triage import Cluster

    grouped: dict[str, dict] = {}
    for row in conn.execute(
        "SELECT key, cluster, cve_ids, link, raw_html FROM items "
        "WHERE cluster IS NOT NULL AND cluster <> ''"
    ):
        entry = grouped.setdefault(row["cluster"], {"rows": [], "cve": set()})
        entry["rows"].append({"key": row["key"], "link": row["link"],
                              "raw_html": row["raw_html"]})
        entry["cve"] |= set(json.loads(row["cve_ids"] or "[]"))

    by_fingerprint = {
        fingerprint(label, sorted(e["cve"])): e for label, e in grouped.items()
    }

    enriched = {r[0] for r in conn.execute(
        "SELECT DISTINCT fingerprint FROM discovery_sightings")}
    cited = {r[0] for r in conn.execute(
        "SELECT DISTINCT fingerprint FROM discovery_sightings "
        "WHERE origin = 'citation'")}
    zero = enriched - cited

    out = {"enriched": len(enriched), "cited": len(cited), "zero": len(zero),
           "unmatched": 0, "gains": 0, "gains_domain": 0}
    for fp in zero:
        entry = by_fingerprint.get(fp)
        if entry is None:
            out["unmatched"] += 1
            continue
        cluster = Cluster(label=fp, impact=0, kind="", cve_ids=[],
                          keys=[r["key"] for r in entry["rows"]],
                          rows=entry["rows"])
        candidates = enrich._feed_attributions(cluster)
        if candidates:
            out["gains"] += 1
        if any(c.domain_match for c in candidates):
            out["gains_domain"] += 1
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="state/cybersauce.db")
    parser.add_argument("--freeze", action="store_true",
                        help="rewrite the frozen fixture the floor test asserts against")
    args = parser.parse_args()
    conn = connect(args.db)
    if args.freeze:
        kept = freeze(corpus_rows(conn))
        print(f"froze {kept:,} anchor-bearing items to {FIXTURE}")
        return
    report(conn)


if __name__ == "__main__":
    main()
