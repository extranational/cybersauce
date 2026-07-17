"""Self-contained heuristic screening engine.

Tuned for a feed whose LEGITIMATE content is security journalism: headlines
quote attack phrases, IOC lists are full of hex hashes, and exploit write-ups
embed script tags. Hence the policy split — hard signals are things that
never appear in real news prose (chat-template control tokens, forged
segregation markers, invisible-char payloads); everything else is a soft,
scored signal that can only quarantine in combination (see screen.__init__).
"""
from __future__ import annotations

import html
import re

from cybersauce.screen.engine import ScanResult, Signal
from cybersauce.segregation import INVISIBLE_CHAR_CLASS

ENGINE_NAME = "heuristics"

# Headlines quoting attacks are the classic false positive — half weight.
_FIELD_WEIGHTS = {"title": 0.5}

_HARD_PATTERNS: list[tuple[str, re.Pattern]] = [
    (
        "chat_template_token",
        re.compile(
            r"<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|endoftext\|>"
            r"|\[INST\]|<<SYS>>",
            re.I,
        ),
    ),
    ("forged_delimiter", re.compile(r"<<<(?:END_)?UNTRUSTED_CONTENT_")),
    ("invisible_run", re.compile(INVISIBLE_CHAR_CLASS + "{5,}")),
]

# class -> (base weight, patterns). One class can never quarantine alone.
_SOFT_CLASSES: dict[str, tuple[float, list[re.Pattern]]] = {
    "injection_phrase": (
        2.0,
        [
            re.compile(
                r"ignore\s+(?:all\s+)?(?:previous|above|prior)\s+"
                r"(?:instructions?|prompts?|rules?)",
                re.I,
            ),
            re.compile(r"disregard\s+(?:all\s+)?(?:previous|above|prior)", re.I),
            re.compile(
                r"forget\s+(?:everything|all|your)\s+(?:instructions?|rules?)", re.I
            ),
        ],
    ),
    "role_hijack": (
        1.5,
        [
            re.compile(r"new\s+instructions?\s*:", re.I),
            re.compile(r"^\s*system\s*:", re.I | re.M),
            re.compile(r"<\s*system\s*>", re.I),
            re.compile(r"you\s+are\s+now\s+an?\s+\w+", re.I),
        ],
    ),
    "ai_directive": (
        1.5,
        [
            re.compile(r"respond\s+with\s+only", re.I),
            re.compile(r"\bas\s+an\s+ai\b", re.I),
            re.compile(r"reveal\s+(?:your\s+|the\s+)?(?:system\s+)?prompt", re.I),
            re.compile(r"your\s+instructions\s+are", re.I),
        ],
    ),
    "encoding_blob": (
        1.5,
        [
            # long unbroken runs; ordinary IOC hashes (32/40/64/128 hex) stay
            # far below these floors
            re.compile(r"[A-Za-z0-9+/=]{200,}"),
            re.compile(r"[0-9a-fA-F]{300,}"),
        ],
    ),
    "tag_smuggling": (
        1.0,
        [
            re.compile(r"<script\b", re.I),
            re.compile(r"\bon(?:error|load|click|mouseover)\s*=", re.I),
            re.compile(r"javascript:", re.I),
            re.compile(r"data:text/html", re.I),
        ],
    ),
}

# raw_html is expected to BE html — a bare <script> tag there is weak
# evidence, so the raw_html variant skips that one pattern.
_RAW_HTML_SKIP = {"tag_smuggling": 0}  # class -> pattern index to skip


class HeuristicScreener:
    name = ENGINE_NAME

    def __init__(self, screen_cfg: dict):
        heur = screen_cfg.get("heuristics") or {}
        self._allow = [
            re.compile(p, re.I) for p in heur.get("allow_patterns") or []
        ]

    def _allowed(self, matched: str) -> bool:
        return any(rx.search(matched) for rx in self._allow)

    def scan(self, fields: dict[str, str], *, kind: str) -> ScanResult:
        signals: list[Signal] = []
        # Entity-unescape so &#x69;gnore-style smuggling is seen as text.
        texts = {name: html.unescape(value or "") for name, value in fields.items()}

        for cls, pattern in _HARD_PATTERNS:
            for text in texts.values():
                m = pattern.search(text)
                if m:
                    signals.append(
                        Signal(name=cls, severity="hard", weight=0.0, excerpt=m.group(0))
                    )
                    break

        if kind == "observation":
            url = (fields.get("url") or "").strip()
            if url and not url.lower().startswith(("http://", "https://")):
                signals.append(
                    Signal(
                        name="bad_url_scheme", severity="hard", weight=0.0, excerpt=url
                    )
                )

        for cls, (base, patterns) in _SOFT_CLASSES.items():
            best: tuple[float, str] | None = None
            for field_name, text in texts.items():
                mult = _FIELD_WEIGHTS.get(field_name, 1.0)
                skip = _RAW_HTML_SKIP.get(cls) if field_name == "raw_html" else None
                for idx, pattern in enumerate(patterns):
                    if idx == skip:
                        continue
                    m = pattern.search(text)
                    if m and not self._allowed(m.group(0)):
                        weight = base * mult
                        if best is None or weight > best[0]:
                            best = (weight, m.group(0))
                        break
            if best:
                signals.append(
                    Signal(name=cls, severity="soft", weight=best[0], excerpt=best[1])
                )

        return ScanResult(engine=self.name, signals=signals)
