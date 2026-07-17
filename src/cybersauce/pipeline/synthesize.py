"""LLM synthesis via OpenRouter (OpenAI-compatible API)."""
from __future__ import annotations

import re

from openai import OpenAI

from cybersauce.config import require_env
from cybersauce.models import Config
from cybersauce.segregation import Envelope

NO_RELEVANT_ITEMS = "NO_RELEVANT_ITEMS"

_FENCE_RE = re.compile(r"```(?:json)?\s*\{.*$", re.S)


def synthesize(
    prompt: Envelope,
    config: Config,
    model: str | None = None,
    max_tokens: int = 3000,
) -> str:
    if not isinstance(prompt, Envelope):
        # Every prompt must be role-separated so no call site can bypass
        # content segregation by concatenating untrusted data into a string.
        raise TypeError("synthesize requires an Envelope, not a plain string")
    client = OpenAI(
        api_key=require_env("OPENROUTER_API_KEY"),
        base_url=config.base_url,
    )
    messages = [
        {"role": "system", "content": prompt.system},
        {"role": "user", "content": prompt.user},
    ]
    resp = client.chat.completions.create(
        model=model or config.model,
        messages=messages,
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
