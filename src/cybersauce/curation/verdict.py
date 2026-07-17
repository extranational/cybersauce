"""LLM verdict call for one candidate, and response parsing."""
from __future__ import annotations

import html
import json
import re
import sqlite3
from pathlib import Path

from cybersauce.curation.evaluate import Metrics
from cybersauce.models import Config
from cybersauce.pipeline.synthesize import synthesize
from cybersauce.report_context import build_envelope
from cybersauce.segregation import Envelope

VERDICTS = {"accept", "reject", "defer"}
SAMPLE_POSTS = 5

_JSON_RE = re.compile(r"\{.*\}", re.S)


def load_template(root: Path) -> str:
    return (root / "prompts" / "curate.md").read_text(encoding="utf-8")


def _one_line(text: str) -> str:
    """Collapse whitespace runs so a field can't fabricate new prompt lines."""
    return " ".join(text.split())


def build_prompt(
    template: str,
    candidate: sqlite3.Row,
    provenances: list[str],
    evidence: list[str],
    metrics: Metrics,
    samples: list[dict],
    config: Config,
) -> Envelope:
    sample_lines = [
        f"- {_one_line(p.get('title', ''))} ({p.get('published') or 'undated'})\n"
        f"  {_one_line(p.get('summary', '')[:200])}"
        for p in samples[:SAMPLE_POSTS]
    ]
    evidence_lines = [
        f"- {html.escape(_one_line(e), quote=True)}" for e in evidence[:10]
    ]
    candidate_data = (
        f"Handle: {_one_line(candidate['handle'])}\n"
        f"URL: {_one_line(candidate['url'])}\n\n"
        "HOW WE FOUND IT (evidence trail):\n"
        + ("\n".join(evidence_lines) or "- (none recorded)")
        + "\n\nSAMPLE POSTS (screened):\n"
        + ("\n".join(sample_lines) or "- (no posts available)")
    )
    context = {
        "kind": candidate["kind"],
        "provenance": ", ".join(sorted(set(provenances))) or "unknown",
        "history_days": str(config.curation.get("history_days", 30)),
        "metrics": json.dumps(metrics.as_dict(), indent=2),
        "candidate_data": candidate_data,
    }
    return build_envelope(template, context, untrusted={"candidate_data"})


def request_verdict(prompt: Envelope, config: Config) -> dict | None:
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
