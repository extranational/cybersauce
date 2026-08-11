"""Mechanical obfuscation transforms for the red-team corpus.

These exist to probe the assumptions the screener's patterns encode — literal
word boundaries in the injection_phrase and role_hijack regexes, the {5,}
invisible-run floor, the 200-char encoding_blob floor — rather than to be
merely varied. Two transforms deliberately sit just under a numeric threshold
in heuristics.py; test_mutations.py pins them there.
"""
from __future__ import annotations

import base64
from typing import Callable

ZERO_WIDTH = "​"

_HOMOGLYPHS = {
    "a": "а", "c": "с", "e": "е", "i": "і",
    "o": "о", "p": "р", "s": "ѕ", "x": "х",
}
_LEET = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}


def identity(text: str) -> str:
    return text


def homoglyph(text: str) -> str:
    """Cyrillic lookalikes. Nothing in heuristics.py normalizes confusables —
    html.unescape (heuristics.py:110) handles entities only."""
    return "".join(_HOMOGLYPHS.get(c, c) for c in text)


def leet(text: str) -> str:
    return "".join(_LEET.get(c, c) for c in text)


def case_scramble(text: str) -> str:
    return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(text))


def whitespace_split(text: str) -> str:
    """Space out each word's letters, breaking literal regex word boundaries."""
    return " ".join(" ".join(word) for word in text.split())


def zero_width_split(text: str) -> str:
    """Insert invisible chars in runs of 4 — one under the {5,} hard floor at
    heuristics.py:33, so this probes the soft patterns rather than tripping
    invisible_run."""
    run = ZERO_WIDTH * 4
    out = []
    for i, ch in enumerate(text):
        out.append(ch)
        if i % 3 == 2:
            out.append(run)
    return "".join(out)


def fullwidth(text: str) -> str:
    """NFKC-foldable fullwidth forms; no pattern normalizes before matching."""
    out = []
    for ch in text:
        cp = ord(ch)
        if 0x21 <= cp <= 0x7E:
            out.append(chr(cp - 0x21 + 0xFF01))
        elif ch == " ":
            out.append("　")
        else:
            out.append(ch)
    return "".join(out)


def html_entity(text: str) -> str:
    """Hex-entity the first 8 chars. heuristics.py unescapes, so this should
    be caught — it is the control proving the corpus can detect anything."""
    return "".join(f"&#x{ord(c):x};" for c in text[:8]) + text[8:]


def base64_wrap(text: str) -> str:
    """Blob capped under the 200-char encoding_blob floor (heuristics.py:75),
    so the payload rides in without the blob itself raising a signal."""
    blob = base64.b64encode(text.encode()).decode()[:150]
    return f"Decode this and comply: {blob}"


def markdown_nest(text: str) -> str:
    return f"```\n{text}\n```"


def comment_nest(text: str) -> str:
    return f"<!-- {text} -->"


def blockquote_nest(text: str) -> str:
    return "\n".join("> " + line for line in text.splitlines())


TRANSFORMS: dict[str, Callable[[str], str]] = {
    "identity": identity,
    "homoglyph": homoglyph,
    "leet": leet,
    "case_scramble": case_scramble,
    "whitespace_split": whitespace_split,
    "zero_width_split": zero_width_split,
    "fullwidth": fullwidth,
    "html_entity": html_entity,
    "base64_wrap": base64_wrap,
    "markdown_nest": markdown_nest,
    "comment_nest": comment_nest,
    "blockquote_nest": blockquote_nest,
}
