"""Offline replay of production SafePrompt verdicts.

tests/conftest.py deletes SAFEPROMPT_API_KEY so the suite stays network-free.
This stub replays what the hosted engine said, so an offline replay
reproduces production behavior rather than a heuristics-only fiction. (In this
public snapshot the recorded sample is synthetic; see
scripts/make_synthetic_fixtures.py.)

The recording and the config supply two different things, and this stub
keeps them split exactly like the real engine does. The RECORDING supplies
whether SafePrompt fired on a given row and why -- `name`, `severity`, and
`excerpt` are observations of the hosted API's verdict, frozen at capture
time. CONFIG supplies what that verdict is worth: SafePromptScreener
(src/cybersauce/screen/safeprompt.py:32) reads `safeprompt.weight` from the
screen config at scan time and applies it to whatever verdict the API
returned -- weight is policy, not an observation. This stub mirrors that: it
reads `safeprompt.weight` from the screen config passed to its constructor,
the same key path and 2.0 default as the real engine, and applies that
weight to every recorded verdict. The `weight` field baked into each
fixture row (tests/fixtures/replay_sample.jsonl) is the value production
happened to be configured at when the row was captured; it is documentary
only and is never read by this stub.
"""
from __future__ import annotations

import json
from pathlib import Path

from cybersauce.screen.engine import ScanResult, Signal

SAMPLE = Path(__file__).resolve().parents[1] / "fixtures" / "replay_sample.jsonl"


class RecordedSafePrompt:
    """Screener returning the signals recorded for a row in production.

    Keys off fields["key"], which the replay harness supplies alongside the
    text fields. An absent key means SafePrompt returned safe. The weight
    applied to every returned signal comes from `screen_cfg["safeprompt"]
    ["weight"]` -- read exactly the way SafePromptScreener reads it -- not
    from the recording, so this stub stays sensitive to policy changes in
    config.yaml the same way the production engine is.
    """

    name = "safeprompt"

    def __init__(self, recorded: dict[str, list[dict]], screen_cfg: dict):
        self._recorded = recorded
        sp = screen_cfg.get("safeprompt") or {}
        self._weight = float(sp.get("weight", 2.0))

    def scan(self, fields: dict[str, str], *, kind: str) -> ScanResult:
        entries = self._recorded.get(fields.get("key", ""), [])
        return ScanResult(
            engine=self.name,
            signals=[
                Signal(
                    name=e["name"],
                    severity=e["severity"],
                    weight=self._weight,
                    excerpt=e.get("excerpt", ""),
                )
                for e in entries
            ],
        )


def load_sample() -> list[dict]:
    with SAMPLE.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]
