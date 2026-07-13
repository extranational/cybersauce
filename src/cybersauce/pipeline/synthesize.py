"""LLM synthesis via OpenRouter (OpenAI-compatible API)."""
from __future__ import annotations

import json
import re

from openai import OpenAI

from cybersauce.config import require_env
from cybersauce.models import Config

NO_RELEVANT_ITEMS = "NO_RELEVANT_ITEMS"

_FENCE_RE = re.compile(r"```json\s*(\{.*?\})\s*```\s*$", re.S)
_UNCLOSED_FENCE_RE = re.compile(r"```json\s*\{.*$", re.S)


def synthesize(prompt: str, config: Config) -> str:
    client = OpenAI(
        api_key=require_env("OPENROUTER_API_KEY"),
        base_url=config.base_url,
    )
    resp = client.chat.completions.create(
        model=config.model,
        messages=[{"role": "user", "content": prompt}],
        max_tokens=3000,
        temperature=0.3,
    )
    content = resp.choices[0].message.content
    if not content or not content.strip():
        raise RuntimeError("LLM returned an empty response")
    return content.strip()


def parse_response(text: str) -> tuple[str, list[dict]]:
    """Split the report from the trailing ```json verdicts fence.

    Malformed or absent JSON degrades gracefully: the report stays usable
    and candidates simply remain pending for the next run."""
    match = _FENCE_RE.search(text)
    if not match:
        # A truncated completion (hit max_tokens) can leave an opening
        # ```json fence with no close — strip it so it never reaches Slack.
        unclosed = _UNCLOSED_FENCE_RE.search(text)
        if unclosed:
            return text[: unclosed.start()].strip(), []
        return text.strip(), []
    report = text[: match.start()].strip()
    try:
        data = json.loads(match.group(1))
        verdicts = data.get("verdicts", [])
        if not isinstance(verdicts, list):
            verdicts = []
    except json.JSONDecodeError:
        verdicts = []
    return report, verdicts
