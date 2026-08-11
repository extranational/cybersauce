"""SafePrompt hosted screening engine (https://safeprompt.dev).

A second, independent opinion on prompt-injection — pattern layer plus
semantic AI validation on their side. Strictly optional and fail-open: no
API key, a timeout, or any error just means the pipeline runs on heuristics
alone. An "unsafe" verdict is a SOFT signal (default weight 2.0): a hosted
classifier judging exploit journalism will false-positive, so it can only
quarantine in combination with a heuristic signal.

Only title+summary are sent (truncated); raw_html never leaves the box.
Observations are never sent — tiny machine-derived strings, not worth quota.
"""
from __future__ import annotations

import time
from contextlib import contextmanager

import httpx

from cybersauce.screen.engine import ScanResult, Signal

ENGINE_NAME = "safeprompt"
DEFAULT_API_URL = "https://api.safeprompt.dev/api/v1/validate"
PROMPT_MAX_CHARS = 8_000
DEFAULT_DEADLINE_SECONDS = 600
# Text fields worth a hosted scan; raw_html is deliberately absent.
_SENT_FIELDS = ("title", "summary")

# Enrichment-run budget, shared across instances: _build_engines constructs a
# fresh screener per screen_text call, so per-run state cannot live on an
# instance. enrich_clusters arms this for the duration of a run; outside a
# run (stored-row screening) no deadline applies and each call opens its own
# client as before.
_RUN_CLIENT: httpx.Client | None = None
_RUN_DEADLINE: float | None = None


@contextmanager
def enrichment_budget(client: httpx.Client, deadline_seconds: float):
    """Arm the per-run wall-clock budget and share the caller's HTTP client.

    Without a bound, a degraded API costs ~5s (the call timeout) per fetched
    page across a whole run — worst case ~30 minutes of added wall clock,
    which is exactly the run lock's TTL, letting a concurrent cron steal the
    lease mid-run. Once the budget expires, scan() reports an error instead
    of calling out; enrichment's fail-closed posture then drops the page,
    visibly (an enrichment_page_error drop), the same as an engine outage.
    """
    global _RUN_CLIENT, _RUN_DEADLINE
    _RUN_CLIENT = client
    _RUN_DEADLINE = time.monotonic() + float(deadline_seconds)
    try:
        yield
    finally:
        _RUN_CLIENT = None
        _RUN_DEADLINE = None


class SafePromptScreener:
    name = ENGINE_NAME

    def __init__(self, screen_cfg: dict, api_key: str, client: httpx.Client | None = None):
        sp = screen_cfg.get("safeprompt") or {}
        self._api_url = sp.get("api_url", DEFAULT_API_URL)
        self._weight = float(sp.get("weight", 2.0))
        self._user_ip = sp.get("user_ip", "127.0.0.1")
        self._timeout = float(sp.get("timeout_seconds", 5))
        self._api_key = api_key
        self._client = client

    def scan(self, fields: dict[str, str], *, kind: str) -> ScanResult:
        if _RUN_DEADLINE is not None and time.monotonic() >= _RUN_DEADLINE:
            return ScanResult(
                engine=self.name,
                error="skipped: enrichment screening deadline exceeded",
            )
        if kind == "observation":
            return ScanResult(engine=self.name)
        text = "\n\n".join(
            fields[f] for f in _SENT_FIELDS if fields.get(f)
        )[:PROMPT_MAX_CHARS]
        if not text.strip():
            return ScanResult(engine=self.name)
        try:
            data = self._validate(text)
        except Exception as e:  # noqa: BLE001 — hosted API must never break cron
            return ScanResult(engine=self.name, error=str(e)[:300])
        if "safe" not in data:
            return ScanResult(
                engine=self.name, error=f"unexpected response shape: {str(data)[:120]}"
            )
        if data["safe"]:
            return ScanResult(engine=self.name)
        threats = ", ".join(data.get("threats") or []) or str(
            data.get("reasoning", "unsafe")
        )
        return ScanResult(
            engine=self.name,
            signals=[
                Signal(
                    name="safeprompt_unsafe",
                    severity="soft",
                    weight=self._weight,
                    excerpt=threats,
                )
            ],
        )

    def _validate(self, text: str) -> dict:
        request = dict(
            url=self._api_url,
            headers={"X-API-Key": self._api_key, "X-User-IP": self._user_ip},
            json={"prompt": text, "sensitivity": "balanced"},
        )
        client = self._client or _RUN_CLIENT
        if client is not None:
            # Shared client (constructor-injected or the enrichment run's):
            # the per-call timeout still applies per request.
            resp = client.post(**request, timeout=self._timeout)
        else:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.post(**request)
        if resp.status_code != 200:
            raise RuntimeError(f"SafePrompt HTTP {resp.status_code}")
        return resp.json()
