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

import httpx

from cybersauce.screen.engine import ScanResult, Signal

ENGINE_NAME = "safeprompt"
DEFAULT_API_URL = "https://api.safeprompt.dev/api/v1/validate"
PROMPT_MAX_CHARS = 8_000
# Text fields worth a hosted scan; raw_html is deliberately absent.
_SENT_FIELDS = ("title", "summary")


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
        if self._client is not None:
            resp = self._client.post(**request)
        else:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.post(**request)
        if resp.status_code != 200:
            raise RuntimeError(f"SafePrompt HTTP {resp.status_code}")
        return resp.json()
