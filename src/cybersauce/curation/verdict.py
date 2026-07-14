"""LLM verdict call for one candidate, and response parsing."""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from cybersauce.curation.evaluate import Metrics
from cybersauce.models import Config
from cybersauce.pipeline.synthesize import synthesize
from cybersauce.report_context import render

VERDICTS = {"accept", "reject", "defer"}
SAMPLE_POSTS = 5

_JSON_RE = re.compile(r"\{.*\}", re.S)


def load_template(root: Path) -> str:
    return (root / "prompts" / "curate.md").read_text(encoding="utf-8")


def build_prompt(
    template: str,
    candidate: sqlite3.Row,
    provenances: list[str],
    evidence: list[str],
    metrics: Metrics,
    samples: list[dict],
    config: Config,
) -> str:
    sample_lines = [
        f"- {p.get('title', '')} ({p.get('published') or 'undated'})\n  {p.get('summary', '')[:200]}"
        for p in samples[:SAMPLE_POSTS]
    ]
    context = {
        "kind": candidate["kind"],
        "handle": candidate["handle"],
        "url": candidate["url"],
        "provenance": ", ".join(sorted(set(provenances))) or "unknown",
        "evidence": "\n".join(f"- {e}" for e in evidence[:10]) or "- (none recorded)",
        "history_days": str(config.curation.get("history_days", 30)),
        "metrics": json.dumps(metrics.as_dict(), indent=2),
        "samples": "\n".join(sample_lines) or "- (no posts available)",
    }
    return render(template, context)


def request_verdict(prompt: str, config: Config) -> dict | None:
    """One LLM call -> {"verdict": ..., "reason": ...}, or None if the
    response is unparseable (candidate stays pending). LLM transport errors
    propagate to the worker (exit 2)."""
    raw = synthesize(prompt, config, model=config.curation.get("model"))
    return parse_verdict(raw)


def parse_verdict(text: str) -> dict | None:
    match = _JSON_RE.search(text)
    if not match:
        return None
    try:
        data = json.loads(match.group(0))
    except json.JSONDecodeError:
        return None
    verdict = data.get("verdict")
    if verdict not in VERDICTS:
        return None
    return {"verdict": verdict, "reason": str(data.get("reason", ""))[:500]}
