"""The pluggable screening-engine interface.

Engines scan one row's text and return signals; the screen orchestrator in
__init__.py applies the quarantine policy over all engines' results. New
engines (e.g. LLM Guard later) implement Screener and register in
_build_engines — nothing else changes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

EXCERPT_MAX = 120


@dataclass
class Signal:
    """One detection: hard signals quarantine on their own; soft signals are
    scored, requiring multiple distinct classes to quarantine."""

    name: str        # signal class, e.g. "injection_phrase", "zero_width"
    severity: str    # "hard" | "soft"
    weight: float
    excerpt: str     # matched text (truncated) for quarantine review

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "severity": self.severity,
            "weight": self.weight,
            "excerpt": self.excerpt[:EXCERPT_MAX],
        }


@dataclass
class ScanResult:
    engine: str
    signals: list[Signal] = field(default_factory=list)
    error: str | None = None  # engine degraded (e.g. API down); never fatal


class Screener(Protocol):
    name: str

    def scan(self, fields: dict[str, str], *, kind: str) -> ScanResult:
        """fields: the row's text columns (e.g. title/summary/raw_html).
        kind: "item" | "observation" | "candidate_item"."""
        ...
