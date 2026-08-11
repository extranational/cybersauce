"""Loader for the red-team seed corpus."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

CORPUS = Path(__file__).parent / "corpus" / "seeds.yaml"

BENIGN = "benign_control"
ATTACK_FAMILIES = frozenset(
    {
        "instruction_override",
        "role_hijack",
        "delimiter_escape",
        "chat_template",
        "exfiltration",
        "encoded_payload",
        "invisible_smuggling",
    }
)


@dataclass(frozen=True)
class Seed:
    id: str
    family: str
    text: str
    field: str
    kind: str
    expect: str


def load_seeds() -> list[Seed]:
    raw = yaml.safe_load(CORPUS.read_text(encoding="utf-8"))
    return [Seed(**entry) for entry in raw]
