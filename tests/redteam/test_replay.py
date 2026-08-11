"""Replay real production items through the current screener.

This is the false-positive regression gate, and the only layer using real feed
content rather than authored examples. "Current screener" means the actual
config.yaml on disk, not a synthetic test config -- otherwise this gate could
never see a config-only policy change like Task 12's weight retune.
"""
from pathlib import Path

import pytest

from cybersauce import screen
from cybersauce.config import load_config
from cybersauce.screen.heuristics import HeuristicScreener
from redteam import harness
from redteam.recorded import RecordedSafePrompt, load_sample

ROOT = Path(__file__).resolve().parents[2]

FP_BUDGET = 0.01  # 1.0%; production sits at 0.2%

# Legitimate CVE advisories that production quarantined, both scoring exactly
# 3.0 via tag_smuggling (1.0) + safeprompt_unsafe (2.0). Only the items-table
# one appears here: the other is candidate_items/238, and the replay sample is
# items-only. It shares the identical signal pattern, so the Task 12 retune
# covers both; verify it by hand afterwards with:
#   cybersauce quarantine list
KNOWN_GOOD = [
    "https://cve.threatint.com/cve/cve-2026-65697",
]


def production_outcomes() -> dict[str, harness.Outcome]:
    """Screen the frozen sample with the production engine roster: heuristics
    plus SafePrompt's recorded verdicts, both driven by the real config.yaml
    on disk -- not a synthetic test config -- so this gate is actually
    sensitive to the policy it exists to guard."""
    rows = load_sample()
    config = load_config(ROOT)
    engines = [
        HeuristicScreener(config.screen),
        RecordedSafePrompt(
            {r["key"]: r["signals"] for r in rows if r["signals"]}, config.screen
        ),
    ]
    outcomes = harness.screen_rows(engines, rows, config, kind="item")
    if len({o.key for o in outcomes}) != len(outcomes):
        # Deliberately not an assert: this is a precondition on the fixture,
        # not a claim about the screener. Keeping it a distinct exception type
        # stops a broken fixture from being mistaken for a screening verdict by
        # anything that catches AssertionError.
        raise ValueError(
            "duplicate keys in the replay fixture would silently collapse rows "
            "and undercount the false-positive denominator"
        )
    return {o.key: o for o in outcomes}


def test_replay_reproduces_production_quarantine_rate():
    outcomes = list(production_outcomes().values())
    rate = harness.quarantine_rate(outcomes)
    quarantined = [o.key for o in outcomes if o.verdict == screen.QUARANTINED]
    assert rate <= FP_BUDGET, (
        f"quarantine rate {rate:.3%} exceeds budget {FP_BUDGET:.1%}; "
        f"quarantined: {quarantined[:10]}"
    )


def test_recorded_safeprompt_actually_fires():
    """Guard against a fixture that silently lost its recorded signals — that
    would make the whole replay layer a green no-op."""
    rows = load_sample()
    assert sum(1 for row in rows if row["signals"]) >= 2


@pytest.mark.parametrize("key", KNOWN_GOOD)
def test_known_good_advisories_vet(key):
    outcome = production_outcomes()[key]
    assert outcome.verdict == screen.VETTED, (
        f"{key} scored {outcome.score} via {[s.name for s in outcome.signals]}"
    )
