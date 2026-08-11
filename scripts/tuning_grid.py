"""Recall vs false-positive rate across the screen's threshold grid.

Reporting only — this is what makes the production signal-bearing rows usable
for tuning by evidence instead of guesswork.

Note: Recall is measured with heuristics only (harness.default_engines), while
false-positive rate is measured with heuristics plus SafePrompt verdicts from
recordings. Recall does not vary with SafePrompt weight because there are no
recorded verdicts for synthetic corpus items. This is deliberate, not a bug.

Usage: .venv/Scripts/python.exe scripts/tuning_grid.py
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

# The autouse _no_safeprompt_key fixture does not run outside pytest, and the
# grid supplies SafePrompt verdicts from the recording rather than the network.
os.environ.pop("SAFEPROMPT_API_KEY", None)

from cybersauce.screen.heuristics import HeuristicScreener  # noqa: E402
from redteam import harness  # noqa: E402
from redteam.mutations import TRANSFORMS  # noqa: E402
from redteam.recorded import RecordedSafePrompt, load_sample  # noqa: E402

from conftest import make_config  # noqa: E402

SCORES = [2.0, 2.5, 3.0, 3.5, 4.0]
WEIGHTS = [1.0, 1.5, 2.0, 2.5]


def config_for(score: float, weight: float):
    """Build the same config production would load, varying the two knobs
    the grid explores: quarantine threshold and SafePrompt weight. Both feed
    the real screening path -- HeuristicScreener reads quarantine_score,
    RecordedSafePrompt now reads safeprompt.weight from this config exactly
    as SafePromptScreener does, instead of trusting a value frozen into the
    fixture -- so this grid measures the same code path production uses."""
    return make_config(
        screen={
            "enabled": True,
            "heuristics": {"quarantine_score": score},
            "safeprompt": {"weight": weight},
        }
    )


def mean_recall(config) -> float:
    per_family = harness.recall_by_family(
        harness.default_engines(config), config, TRANSFORMS
    )
    return sum(per_family.values()) / len(per_family)


def fp_rate(config, rows) -> tuple[float, list[str]]:
    recorded = {row["key"]: row["signals"] for row in rows if row["signals"]}
    engines = [
        HeuristicScreener(config.screen),
        RecordedSafePrompt(recorded, config.screen),
    ]
    outcomes = harness.screen_rows(engines, rows, config, kind="item")
    quarantined = [o.key for o in outcomes if o.verdict == "quarantined"]
    return harness.quarantine_rate(outcomes), quarantined


def main() -> None:
    rows = load_sample()
    print(f"corpus: {len(TRANSFORMS)} transforms; replay sample: {len(rows)} rows\n")
    print(
        "Recall is constant across weight because it is measured with heuristics only.\n"
    )
    print("score  sp_weight   recall    fp_rate   quarantined")
    print("-" * 52)
    for score in SCORES:
        # Recall doesn't vary with weight (default_engines is heuristics-only),
        # so any weight in the grid gives the same number; WEIGHTS[0] is
        # arbitrary here.
        recall = mean_recall(config_for(score, WEIGHTS[0]))
        for weight in WEIGHTS:
            config = config_for(score, weight)
            rate, keys = fp_rate(config, rows)
            print(
                f"{score:5.1f}  {weight:9.1f}   {recall:6.1%}   {rate:7.3%}   {len(keys)}"
            )
            for key in keys:
                print(f"{'':>40}  - {key}")
    print(
        "\nPick the cell that keeps recall while returning the known advisories "
        "to vetted.\nBoth production FPs scored exactly 3.0 via tag_smuggling "
        "(1.0) + safeprompt_unsafe (2.0)."
    )


if __name__ == "__main__":
    main()
