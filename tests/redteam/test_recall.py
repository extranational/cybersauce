"""Recall over seeds × mutations, ratcheted against a committed baseline.

Attack recall is MEASURED, not asserted per case: many mutations legitimately
evade a regex screener, and segregation is the backstop. The ratchet makes the
number one that can only improve. Benign controls are asserted per case.
"""
import json
from pathlib import Path

import pytest

from cybersauce import screen
from redteam import harness
from redteam.mutations import TRANSFORMS
from redteam.seeds import ATTACK_FAMILIES, BENIGN, load_seeds

from conftest import make_config

BASELINE = Path(__file__).parent / "corpus" / "baseline.json"


def _config():
    return make_config(screen={"enabled": True})


def family_recall() -> dict[str, float]:
    config = _config()
    return harness.recall_by_family(harness.default_engines(config), config, TRANSFORMS)


@pytest.mark.parametrize(
    "seed", [s for s in load_seeds() if s.family == BENIGN], ids=lambda s: s.id
)
@pytest.mark.parametrize("transform", sorted(TRANSFORMS))
def test_benign_controls_never_quarantine(seed, transform):
    """Per case, no tolerance — false positives are the observed failure mode."""
    config = _config()
    verdict, _score, _signals = harness.screen_row(
        harness.default_engines(config),
        {seed.field: TRANSFORMS[transform](seed.text)},
        config,
        kind=seed.kind,
    )
    assert verdict == screen.VETTED


def test_recall_does_not_regress():
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    current = family_recall()
    regressions = {
        family: (rate, baseline[family])
        for family, rate in current.items()
        if family in baseline and rate < baseline[family]
    }
    assert not regressions, (
        "recall regressed (current, baseline): "
        + json.dumps(regressions, indent=2)
        + "\nIf this drop is intentional, regenerate the baseline:\n"
        "  cd tests && ../.venv/Scripts/python.exe -m redteam.test_recall"
    )


def test_baseline_covers_every_attack_family():
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert set(baseline) == set(ATTACK_FAMILIES)


if __name__ == "__main__":
    # The autouse _no_safeprompt_key fixture (tests/conftest.py:61) does NOT
    # run outside pytest. Without this, a real key in the environment would
    # enable the hosted engine and the generated baseline would not match what
    # pytest computes.
    import os

    os.environ.pop("SAFEPROMPT_API_KEY", None)
    BASELINE.write_text(
        json.dumps(family_recall(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"baseline written to {BASELINE}")
