"""Replay a recorded item sample through the current screener.

This is the false-positive regression gate. In production it replays real feed
items with the SafePrompt verdicts recorded against them; in this public
snapshot the sample is synthetic (scripts/make_synthetic_fixtures.py), built to
reproduce the same signal patterns. "Current screener" means the actual
config.yaml on disk, not a synthetic test config -- otherwise this gate could
never see a config-only policy change like Task 12's weight retune.
"""
import copy
from pathlib import Path

import pytest

from cybersauce import screen
from cybersauce.config import load_config
from cybersauce.screen.heuristics import HeuristicScreener
from redteam import harness
from redteam.recorded import RecordedSafePrompt, load_sample

ROOT = Path(__file__).resolve().parents[2]

FP_BUDGET = 0.001  # 0.1%: at most 1 of the 1500 rows in the production
                   # sample (0 of the 300 synthetic rows in this public
                   # snapshot). Observed at the shipped config: 0/1500.
                   # The old 1% budget passed at
                   # every weight in the tuning grid — even 2.5, which carries
                   # 3 known FPs — so it gated nothing; the budget has to sit
                   # close enough to the observed rate that a single new FP
                   # class trips it.

# The three legitimate items-table CVE advisories that carried the
# tag_smuggling + safeprompt_unsafe signal pair in production. -65697's
# heuristic match landed in a full-weight field and actually quarantined
# pre-retune (1.0 + 2.0 = 3.0); the other two matched in the half-weight
# title and vetted at 2.5, one config nudge from the threshold — so all
# three gate here, per key, independent of the aggregate budget.
# Production's second quarantine, candidate_items/238, shares the identical
# signal pattern but cannot appear in this items-only sample; verify it by
# hand afterwards with:
#   cybersauce quarantine list
KNOWN_GOOD = [
    "https://cve.threatint.com/cve/cve-2026-57530",
    "https://cve.threatint.com/cve/cve-2026-65697",
    "https://cve.threatint.com/cve/cve-2026-65841",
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


def test_replay_gate_catches_a_weight_regression():
    """The known-good gate must still bite on the synthetic sample: putting the
    SafePrompt weight back to its pre-retune 2.0 quarantines the advisory whose
    javascript: match sits in a full-weight field (1.0 + 2.0 = 3.0), exactly as
    production did before the 2026-08-10 retune."""
    rows = load_sample()
    config = load_config(ROOT)
    regressed = copy.deepcopy(config.screen)
    regressed["safeprompt"]["weight"] = 2.0
    engines = [
        HeuristicScreener(config.screen),
        RecordedSafePrompt(
            {r["key"]: r["signals"] for r in rows if r["signals"]}, regressed
        ),
    ]
    outcomes = {o.key: o for o in harness.screen_rows(engines, rows, config, kind="item")}
    quarantined = [k for k in KNOWN_GOOD if outcomes[k].verdict == screen.QUARANTINED]
    assert quarantined, "weight 2.0 no longer quarantines any known-good advisory"
