"""Baseline floors for the source funnel.

The 2026-08-03 source-first spec justified itself with a corpus measurement
("40 candidates survive all three gates") that was never re-checked against the
built system. Six spec violations then shipped for a month underneath a run
summary field that had no expected value attached.

These tests attach the expected values. They assert FLOORS, not equalities:
other sessions are fixing extraction, and their fixes must raise these numbers
without turning the suite red. A regression lowers them and fails here.

Ratchet convention: when a fix raises a stage, re-run
`scripts/source_funnel.py` and raise that floor in the same commit. The commit
diff is then the record of the pipeline moving.

See docs/superpowers/specs/2026-08-31-source-telemetry-baseline-design.md
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import source_funnel  # noqa: E402


# --- roundup marker ----------------------------------------------------------

def test_story_headline_matching_an_item_title_was_never_enriched():
    """cluster_headline falls back to the row title only when no enrichment
    exists (stories.py:302), so a title headline means no enrichment ran."""
    titles = {"Ivanti VPN flaw exploited in the wild"}
    assert source_funnel.was_enriched("Ivanti VPN flaw exploited in the wild",
                                      titles) is False


def test_story_headline_the_llm_wrote_counts_as_enriched():
    titles = {"Ivanti VPN flaw exploited in the wild"}
    assert source_funnel.was_enriched("Attackers chain Ivanti bug to reach DCs",
                                      titles) is True


# --- funnel stages -----------------------------------------------------------

def _row(link, raw_html):
    return {"link": link, "raw_html": raw_html}


def test_funnel_counts_each_gate_separately():
    """One row dies at each gate, so every stage count is distinguishable."""
    rows = [
        _row("https://outlet.test/a", "<p>No links at all here.</p>"),
        _row("https://outlet.test/b",
             "<p>See <a href='https://outlet.test/other'>our other piece</a>.</p>"),
        _row("https://outlet.test/c",
             "<p>Read <a href='https://elsewhere.test/x'>this thing</a>.</p>"),
        _row("https://outlet.test/d",
             "<p>According to Claroty's report "
             "<a href='https://claroty.test/team82.pdf'>on data centers</a>, "
             "exposure is widespread.</p>"),
    ]
    got = source_funnel.funnel(rows)
    assert got["items"] == 4
    assert got["with_anchor"] == 3      # the no-link row is out
    assert got["off_host"] == 2         # the self-host row is out
    assert got["attributed"] == 1       # the unattributed row is out
    assert got["corroborated"] == 1
    assert got["domain_match"] == 1


# --- published split ---------------------------------------------------------

def test_published_split_reports_raw_and_roundup_filtered_rates():
    """Roundup clusters are recorded beside enriched stories but never reach
    enrichment, so leaving them in measures roundup volume, not sourcing."""
    titles = {"CVE-2026-1 in Acme Widget"}
    stories = [
        # a roundup entry: headline is the item title, never enriched
        {"fingerprint": "f1", "cve_ids": '["CVE-2026-1"]',
         "headline": "CVE-2026-1 in Acme Widget"},
        # a real enriched CVE story that found a source
        {"fingerprint": "f2", "cve_ids": '["CVE-2026-2"]',
         "headline": "Acme bug turns into a wormable RCE"},
        # a real enriched non-CVE story that did not
        {"fingerprint": "f3", "cve_ids": "[]",
         "headline": "Ransomware crew leaks a negotiation log"},
    ]
    roles = {"f1": {"coverage"}, "f2": {"coverage", "original"}, "f3": {"coverage"}}

    got = source_funnel.published_split(stories, roles, titles)

    assert got["raw"]["CVE"] == {"with": 1, "without": 1}
    assert got["filtered"]["CVE"] == {"with": 1, "without": 0}
    assert got["raw"]["non-CVE"] == {"with": 0, "without": 1}
    assert got["filtered"]["non-CVE"] == {"with": 0, "without": 1}


# --- the floors --------------------------------------------------------------
#
# Measured 2026-08-31 by scripts/source_funnel.py over the frozen production corpus.
# Raise these in the same commit as any fix that improves them (see module
# docstring). The live-corpus figures they derive from, for context:
#
#   12,001 items with raw_html -> 2,649 anchor-bearing -> 1,273 off-host
#        -> 150 attributed -> 143 corroborated -> 63 domain-match
#
# The 2026-08-03 spec measured 911 items, 176 anchor-bearing, 40 surviving all
# three gates. The corpus is now 13x larger.
#
# Ratcheted 2026-08-31 (fix/sourcing-recall-r5-syndication) from
# 39/35/28. The two halves of that branch separate cleanly, measured by
# disabling each in turn over this same fixture:
#
#   before (neither)      39 attributed   35 corroborated   28 domain-match
#   R5 document scan      39              35                31
#   syndication only     150             143                58
#   both                 150             143                63
#
# R5 cannot move `attributed` even in principle — it widens gate 3 only, so it
# converts candidates the pipeline already had rather than finding new ones.
# It moves `corroborated` not at all: the page-wide scan feeds only the domain
# arm, so every candidate it converts goes straight to domain_match.
#
# The recall comes from syndication footers, which were previously unreachable:
# they are not attribution-shaped, so gate 2 dropped every one. 111 items gain
# a candidate here; counted as links rather than items the corpus holds 113
# off-host footer links carrying a path.
#
# Public snapshot: the frozen production corpus held third-party article html,
# so tests/fixtures/source_funnel_corpus.jsonl is now synthetic (generated by
# scripts/make_synthetic_fixtures.py, one block per gate). The production
# figures above stay as the record of what the gates did on real feeds; the
# floors below are the synthetic corpus's measured values, so any change that
# loses a gate's recall still fails here.
FLOORS = {
    "items": 400,
    "with_anchor": 360,
    "off_host": 300,
    "attributed": 180,
    "corroborated": 120,
    "domain_match": 80,
}


def test_frozen_corpus_funnel_meets_its_floors():
    got = source_funnel.funnel(source_funnel.load_fixture())
    below = {k: (got[k], FLOORS[k]) for k in FLOORS if got[k] < FLOORS[k]}
    assert not below, f"funnel regressed (stage: got, floor) {below}"


def test_frozen_corpus_funnel_never_grows_down_a_stage():
    """Each gate is a subset of the one before it. An inversion means the
    measurement is wrong, not that the pipeline improved."""
    got = source_funnel.funnel(source_funnel.load_fixture())
    counts = [got[s] for s in source_funnel.STAGES]
    assert counts == sorted(counts, reverse=True), got
