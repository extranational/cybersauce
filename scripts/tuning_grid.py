"""Recall vs false-positive rate across the screen's threshold grid.

Reporting only — this is what makes the production signal-bearing rows usable
for tuning by evidence instead of guesswork.

Recall is measured under BOTH rosters, so the weight axis can actually move
it: heuristics alone, and heuristics plus SafePrompt modeled as flagging
every attack text at the configured weight (harness.UnsafeStubSafePrompt —
an upper bound, since there are no recorded verdicts for synthetic corpus
items). False-positive rate uses the recorded production verdicts.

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


def mean_recall(config, engines) -> float:
    per_family = harness.recall_by_family(engines, config, TRANSFORMS)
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
        "recall(heur) is heuristics-only; recall(+sp) models SafePrompt as\n"
        "flagging every attack text at the configured weight (upper bound).\n"
    )
    print("score  sp_weight   recall(heur)  recall(+sp)   fp_rate   quarantined")
    print("-" * 68)
    for score in SCORES:
        # Heuristics-only recall is weight-independent by construction;
        # WEIGHTS[0] is arbitrary here. The modeled roster's recall is not —
        # that is the column the weight knob has to answer to.
        recall_h = mean_recall(
            config_for(score, WEIGHTS[0]),
            harness.default_engines(config_for(score, WEIGHTS[0])),
        )
        for weight in WEIGHTS:
            config = config_for(score, weight)
            recall_sp = mean_recall(config, harness.modeled_engines(config))
            rate, keys = fp_rate(config, rows)
            print(
                f"{score:5.1f}  {weight:9.1f}   {recall_h:12.1%}  {recall_sp:11.1%}"
                f"   {rate:7.3%}   {len(keys)}"
            )
            for key in keys:
                print(f"{'':>40}  - {key}")
    print(
        "\nPick the cell that keeps both recall columns while returning the "
        "known advisories\nto vetted. Both production FPs scored exactly 3.0 "
        "via tag_smuggling (1.0) +\nsafeprompt_unsafe (2.0)."
    )


if __name__ == "__main__":
    main()
