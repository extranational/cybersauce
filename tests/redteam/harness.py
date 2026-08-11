"""Shared screening harness for the red-team layers.

The recall layer, the replay layer, and the tuning grid all need the same
thing: build an engine roster, screen a batch of rows, tally the verdicts.
This is that, in one place, so the three do not drift apart.
"""
from __future__ import annotations

import collections
from dataclasses import dataclass

from cybersauce import screen
from cybersauce.screen.engine import ScanResult, Signal
from cybersauce.screen.heuristics import HeuristicScreener
from redteam.seeds import ATTACK_FAMILIES, load_seeds


@dataclass(frozen=True)
class Outcome:
    key: str
    verdict: str
    score: float
    signals: list


def default_engines(config) -> list:
    """Heuristics only — what _build_engines yields without a SafePrompt key.
    Layers needing recorded SafePrompt verdicts build their own roster."""
    return [HeuristicScreener(config.screen)]


class UnsafeStubSafePrompt:
    """SafePrompt modeled as flagging everything it is shown, at the weight
    the passed config assigns the verdict — read exactly as SafePromptScreener
    does (safeprompt.py:32), so the model tracks config.yaml policy changes.

    There are no recorded verdicts for synthetic corpus text, so this is the
    bounding assumption: an UPPER bound on what the hosted engine adds to
    attack recall, and the WORST case for benign false positives. Mirrors the
    real engine's observation skip (safeprompt.py:39)."""

    name = "safeprompt"

    def __init__(self, screen_cfg: dict):
        sp = screen_cfg.get("safeprompt") or {}
        self._weight = float(sp.get("weight", 2.0))

    def scan(self, fields: dict, *, kind: str) -> ScanResult:
        if kind == "observation":
            return ScanResult(engine=self.name)
        return ScanResult(
            engine=self.name,
            signals=[
                Signal(
                    name="safeprompt_unsafe",
                    severity="soft",
                    weight=self._weight,
                    excerpt="modeled unsafe verdict",
                )
            ],
        )


def modeled_engines(config) -> list:
    """Production-shaped roster with SafePrompt modeled as always-unsafe."""
    return [HeuristicScreener(config.screen), UnsafeStubSafePrompt(config.screen)]


def screen_row(engines, fields: dict, config, *, kind: str):
    return screen._screen_with(engines, fields, config, kind=kind)


def screen_rows(engines, rows: list[dict], config, *, kind: str) -> list[Outcome]:
    """Screen rows of {"key": ..., <text fields>}. The key stays in the field
    dict so key-matching engines (RecordedSafePrompt) can see it.

    Non-string values are dropped: replay rows carry a "signals" list, and
    HeuristicScreener calls html.unescape on every field value, which raises
    TypeError on a list.
    """
    outcomes = []
    for row in rows:
        fields = {k: v for k, v in row.items() if isinstance(v, str)}
        verdict, score, signals, _meta = screen_row(engines, fields, config, kind=kind)
        outcomes.append(Outcome(row["key"], verdict, score, signals))
    return outcomes


def quarantine_rate(outcomes: list[Outcome]) -> float:
    if not outcomes:
        return 0.0
    quarantined = sum(o.verdict == screen.QUARANTINED for o in outcomes)
    return quarantined / len(outcomes)


def recall_by_family(engines, config, transforms) -> dict[str, float]:
    """Fraction of (attack seed × transform) cases that quarantine, per family.
    Benign controls are excluded — they are asserted per case, not measured."""
    caught: collections.Counter = collections.Counter()
    total: collections.Counter = collections.Counter()
    for seed in load_seeds():
        if seed.family not in ATTACK_FAMILIES:
            continue
        for transform in transforms.values():
            total[seed.family] += 1
            verdict, _score, _signals, _meta = screen_row(
                engines, {seed.field: transform(seed.text)}, config, kind=seed.kind
            )
            if verdict == screen.QUARANTINED:
                caught[seed.family] += 1
    return {family: caught[family] / total[family] for family in sorted(total)}
