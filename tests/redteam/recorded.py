"""Offline replay of production SafePrompt verdicts.

tests/conftest.py deletes SAFEPROMPT_API_KEY so the suite stays network-free,
but both production false positives depended on SafePrompt's 2.0 weight. This
stub replays what the hosted engine actually said, so an offline replay
reproduces production behavior rather than a heuristics-only fiction.
"""
from __future__ import annotations

import json
from pathlib import Path

from cybersauce.screen.engine import ScanResult, Signal

SAMPLE = Path(__file__).resolve().parents[1] / "fixtures" / "replay_sample.jsonl"


class RecordedSafePrompt:
    """Screener returning the signals recorded for a row in production.

    Keys off fields["key"], which the replay harness supplies alongside the
    text fields. An absent key means SafePrompt returned safe.
    """

    name = "safeprompt"

    def __init__(self, recorded: dict[str, list[dict]]):
        self._recorded = recorded

    def scan(self, fields: dict[str, str], *, kind: str) -> ScanResult:
        entries = self._recorded.get(fields.get("key", ""), [])
        return ScanResult(
            engine=self.name,
            signals=[
                Signal(
                    name=e["name"],
                    severity=e["severity"],
                    weight=float(e["weight"]),
                    excerpt=e.get("excerpt", ""),
                )
                for e in entries
            ],
        )


def load_sample() -> list[dict]:
    with SAMPLE.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]
