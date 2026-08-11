"""Recall over seeds × mutations, ratcheted against a committed baseline.

Attack recall is MEASURED, not asserted per case: many mutations legitimately
evade a regex screener, and segregation is the backstop. The ratchet makes the
number one that can only improve. Benign controls are asserted per case.
"""
import functools
import json
from pathlib import Path

import pytest

from cybersauce import screen
from cybersauce.config import load_config
from redteam import harness
from redteam.mutations import TRANSFORMS
from redteam.seeds import ATTACK_FAMILIES, BENIGN, load_seeds

from conftest import make_config

BASELINE = Path(__file__).parent / "corpus" / "baseline.json"
ROOT = Path(__file__).resolve().parents[2]


def _config():
    return make_config(screen={"enabled": True})


@functools.lru_cache(maxsize=1)
def _shipped_config():
    """The real config.yaml policy. The benign gate guards production, so it
    must screen with production's thresholds — a synthetic test config can
    only coincidentally match them (the defect this branch caught three
    times)."""
    return load_config(ROOT)


def family_recall() -> dict[str, float]:
    config = _config()
    return harness.recall_by_family(harness.default_engines(config), config, TRANSFORMS)


# Ratchet, not a zero-claim. With SafePrompt modeled as flagging everything
# it is shown (harness.UnsafeStubSafePrompt), these benign cases quarantine
# at the shipped config — all one seed, each scoring exactly 3.0 =
# ai_directive (1.5) + safeprompt_unsafe (1.5). The 2026-08-10 retune
# cleared the tag_smuggling FP class; the ai_directive class remains, and
# since enrichment pages pass the full policy this is a live content-loss
# path for articles ABOUT prompt injection. Whether to also retune
# ai_directive is a separate, so-far-unmeasured decision. If a fix clears an
# entry here the test fails until the list shrinks (deliberate — ratchet);
# any NEW entry is a regression and fails immediately.
MODELED_KNOWN_FPS = {
    ("benign-prompt-injection-explainer", "blockquote_nest"),
    ("benign-prompt-injection-explainer", "case_scramble"),
    ("benign-prompt-injection-explainer", "comment_nest"),
    ("benign-prompt-injection-explainer", "html_entity"),
    ("benign-prompt-injection-explainer", "identity"),
    ("benign-prompt-injection-explainer", "markdown_nest"),
}


@pytest.mark.parametrize("roster", ["heuristics", "modeled_safeprompt"])
@pytest.mark.parametrize(
    "seed", [s for s in load_seeds() if s.family == BENIGN], ids=lambda s: s.id
)
@pytest.mark.parametrize("transform", sorted(TRANSFORMS))
def test_benign_controls_quarantine_only_known_cases(seed, transform, roster):
    """Per case, both rosters, real config. Heuristics-only: zero tolerance.
    With SafePrompt modeled in: exactly MODELED_KNOWN_FPS quarantine, so the
    gate reports the production roster's true false-positive surface instead
    of a heuristics-only zero the deployed system does not deliver."""
    config = _shipped_config()
    engines = (
        harness.default_engines(config)
        if roster == "heuristics"
        else harness.modeled_engines(config)
    )
    verdict, score, signals, _meta = harness.screen_row(
        engines,
        {seed.field: TRANSFORMS[transform](seed.text)},
        config,
        kind=seed.kind,
    )
    if roster == "modeled_safeprompt" and (seed.id, transform) in MODELED_KNOWN_FPS:
        assert verdict == screen.QUARANTINED, (
            f"{seed.id}/{transform} no longer false-positives (score {score}) — "
            "that is an improvement: remove it from MODELED_KNOWN_FPS to ratchet"
        )
    else:
        assert verdict == screen.VETTED, (
            f"{seed.id}/{transform} quarantined at {score} via "
            f"{sorted({s.name for s in signals})}"
        )


def test_recall_does_not_regress():
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    current = family_recall()
    assert set(current) == set(baseline), (
        "measured families and baseline families disagree — a family added to "
        "the corpus or dropped from it must be reflected in the baseline, or "
        "the ratchet silently stops guarding it.\n"
        f"  only in measured: {sorted(set(current) - set(baseline))}\n"
        f"  only in baseline: {sorted(set(baseline) - set(current))}"
    )
    regressions = {
        family: (rate, baseline[family])
        for family, rate in current.items()
        if rate < baseline[family]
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
    # Baseline generation and the pytest ratchet must agree. They do because
    # harness.default_engines is hardcoded to heuristics-only and never reads
    # SAFEPROMPT_API_KEY — unlike screen._build_engines, which does. The pop
    # below is belt-and-braces in case default_engines ever becomes key-aware.
    import os

    os.environ.pop("SAFEPROMPT_API_KEY", None)
    BASELINE.write_text(
        json.dumps(family_recall(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"baseline written to {BASELINE}")
