"""LLM synthesis via OpenRouter (OpenAI-compatible API)."""
from __future__ import annotations

import re

from openai import OpenAI

from cybersauce.config import require_env
from cybersauce.models import Config

NO_RELEVANT_ITEMS = "NO_RELEVANT_ITEMS"

_FENCE_RE = re.compile(r"```(?:json)?\s*\{.*$", re.S)


def synthesize(
    prompt: str, config: Config, model: str | None = None, max_tokens: int = 3000
) -> str:
    client = OpenAI(
        api_key=require_env("OPENROUTER_API_KEY"),
        base_url=config.base_url,
    )
    resp = client.chat.completions.create(
        model=model or config.model,
        messages=[{"role": "user", "content": prompt}],
        max_tokens=max_tokens,
        temperature=0.3,
    )
    content = resp.choices[0].message.content
    if not content or not content.strip():
        raise RuntimeError("LLM returned an empty response")
    return content.strip()


def clean_report(text: str) -> str:
    """Strip any trailing JSON fence the model emits out of habit — closed or
    truncated at max_tokens — so it never reaches Slack."""
    match = _FENCE_RE.search(text)
    if match:
        return text[: match.start()].strip()
    return text.strip()
