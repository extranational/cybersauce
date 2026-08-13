"""LLM synthesis via OpenRouter (OpenAI-compatible API)."""
from __future__ import annotations

import re

from openai import OpenAI

from cybersauce.config import require_env
from cybersauce.models import Config
from cybersauce.segregation import Envelope

NO_RELEVANT_ITEMS = "NO_RELEVANT_ITEMS"

_FENCE_RE = re.compile(r"```(?:json)?\s*\{.*$", re.S)


class EmptyResponseError(RuntimeError):
    """The API call succeeded but message.content came back blank. Distinct
    from transport errors so callers can retry it specifically; the message
    carries finish_reason/usage/provider because a reasoning model that spends
    its whole max_tokens budget thinking produces exactly this symptom."""


def _empty_response_diagnostics(resp, model: str) -> str:
    # Defensive getattr throughout: a degraded provider may omit any of these.
    choice = resp.choices[0]
    usage = getattr(resp, "usage", None)
    details = getattr(usage, "completion_tokens_details", None)
    fields = {
        "model": model,
        "provider": getattr(resp, "provider", None),  # OpenRouter extension
        "finish_reason": getattr(choice, "finish_reason", None),
        "completion_tokens": getattr(usage, "completion_tokens", None),
        "reasoning_tokens": getattr(details, "reasoning_tokens", None),
    }
    return ", ".join(f"{k}={v}" for k, v in fields.items() if v is not None)


def synthesize(
    prompt: Envelope,
    config: Config,
    model: str | None = None,
    max_tokens: int = 3000,
    reasoning: dict | None = None,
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
    extra = {}
    if reasoning is not None:
        # OpenRouter-only knob, e.g. {"max_tokens": 1000}: caps how much of
        # the completion budget a reasoning model may spend thinking.
        extra["extra_body"] = {"reasoning": reasoning}
    resp = client.chat.completions.create(
        model=model or config.model,
        messages=messages,
        max_tokens=max_tokens,
        temperature=0.3,
        **extra,
    )
    content = resp.choices[0].message.content
    if not content or not content.strip():
        diag = _empty_response_diagnostics(resp, model or config.model)
        raise EmptyResponseError(f"LLM returned an empty response ({diag})")
    return content.strip()


def clean_report(text: str) -> str:
    """Strip any trailing JSON fence the model emits out of habit — closed or
    truncated at max_tokens — so it never reaches Slack."""
    match = _FENCE_RE.search(text)
    if match:
        return text[: match.start()].strip()
    return text.strip()
