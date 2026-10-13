"""TinyFish search + fetch client. Transport only: no screening, no config
policy -- websearch.py and enrich.py own those and call in here.

Every failure surfaces as ProviderError so callers have one thing to catch.
The API key rides only in the X-API-Key header and is scrubbed from any
message that leaves this module, because httpx errors and response bodies can
echo request details.

Limits (TinyFish docs, matched by the probe client's 900 search / 400 fetch run with
zero errors): search 30 req/min; fetch 150 urls/min and 1000 urls/day. The
daily cap is enforced by enrich's kv budget, not here -- a client has no
durable state.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable

import httpx

from cybersauce.config import require_env

SEARCH_URL = "https://api.search.tinyfish.ai"
FETCH_URL = "https://api.fetch.tinyfish.ai"
KEY_ENV = "TINYFISH_API_KEY"

SEARCH_PER_MINUTE = 30
FETCH_URLS_PER_MINUTE = 150
MAX_FETCH_URLS = 10            # API accepts 1..10 urls per request
PER_URL_TIMEOUT_MS = 30_000    # API accepts 1..110000; p95 is ~10 s per url
# Wall clock for one fetch request: every url may take its full per-url
# timeout, plus slack for the round trip.
_FETCH_HTTP_TIMEOUT = PER_URL_TIMEOUT_MS / 1000 + 10
_SEARCH_HTTP_TIMEOUT = 15

RETRIES = 3
BACKOFF_SECONDS = 2.0
# A hostile or broken Retry-After must not park a pipeline run.
MAX_RETRY_AFTER_SECONDS = 30.0

# The content field of a fetch result is not pinned by the contract (the probe client
# passes results through opaque), so it is read defensively, in this order.
CONTENT_KEYS = ("content", "text", "markdown")


class ProviderError(Exception):
    pass


class RateLimiter:
    """Sliding one-minute window. Clock and sleep are injectable so tests run
    without waiting."""

    def __init__(
        self, per_minute: int,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.per_minute = per_minute
        self._clock = clock
        self._sleep = sleep
        self._stamps: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self, n: int = 1) -> None:
        """Block until n units fit in the window, then claim them."""
        n = min(n, self.per_minute)
        while True:
            with self._lock:
                now = self._clock()
                while self._stamps and now - self._stamps[0] >= 60.0:
                    self._stamps.popleft()
                if len(self._stamps) + n <= self.per_minute:
                    self._stamps.extend([now] * n)
                    return
                # Wait until enough of the oldest stamps age out.
                wait = 60.0 - (now - self._stamps[len(self._stamps) + n - self.per_minute - 1])
            self._sleep(max(wait, 0.0))


# Process-wide: a backfill loop and an enrichment run share one quota, so the
# limiters live here rather than on each client instance.
SEARCH_LIMITER = RateLimiter(SEARCH_PER_MINUTE)
FETCH_LIMITER = RateLimiter(FETCH_URLS_PER_MINUTE)


def _redact(text: str, key: str) -> str:
    return text.replace(key, "[redacted]") if key else text


def _retry_delay(resp: httpx.Response, attempt: int) -> float:
    raw = resp.headers.get("Retry-After", "")
    try:
        return min(max(float(raw), 0.0), MAX_RETRY_AFTER_SECONDS)
    except ValueError:
        return BACKOFF_SECONDS * (2 ** attempt)


def send_with_retry(
    client: httpx.Client, request: httpx.Request, *, key: str = "",
    retries: int = RETRIES, sleep: Callable[[float], None] = time.sleep,
) -> httpx.Response:
    """429 and 5xx retry with backoff (Retry-After wins when present); any
    other non-200 raises at once, since retrying a 401/400 cannot help."""
    last = "no attempt made"
    for attempt in range(retries + 1):
        try:
            resp = client.send(request)
        except httpx.HTTPError as e:
            raise ProviderError(_redact(f"transport error: {type(e).__name__}", key)) from None
        if resp.status_code == 200:
            return resp
        last = f"HTTP {resp.status_code}"
        if resp.status_code != 429 and resp.status_code < 500:
            raise ProviderError(last)
        if attempt < retries:
            sleep(_retry_delay(resp, attempt))
    raise ProviderError(f"{last} after {retries} retries")


def _timeout_ext(seconds: float) -> dict:
    # Client.send has no per-call timeout; a prebuilt Request carries it here.
    return {"timeout": httpx.Timeout(seconds).as_dict()}


def build_search_request(query: str, key: str) -> httpx.Request:
    return httpx.Request(
        "GET", SEARCH_URL,
        params={"query": query, "location": "US"},
        headers={"X-API-Key": key},
        extensions=_timeout_ext(_SEARCH_HTTP_TIMEOUT),
    )


def build_fetch_request(
    urls: list[str], key: str, fmt: str = "html", links: bool = True, ttl: int = 0,
) -> httpx.Request:
    if not 1 <= len(urls) <= MAX_FETCH_URLS:
        raise ProviderError(f"fetch takes 1..{MAX_FETCH_URLS} urls, got {len(urls)}")
    return httpx.Request(
        "POST", FETCH_URL,
        json={"urls": urls, "format": fmt, "links": links, "ttl": ttl,
              "per_url_timeout_ms": PER_URL_TIMEOUT_MS},
        headers={"X-API-Key": key},
        extensions=_timeout_ext(_FETCH_HTTP_TIMEOUT),
    )


def extract_content(item: object) -> str | None:
    """First non-empty content field of one fetch result, else None (the item
    is then a failure -- no key is invented)."""
    if not isinstance(item, dict):
        return None
    for name in CONTENT_KEYS:
        value = item.get(name)
        if isinstance(value, str) and value.strip():
            return value
    return None


class TinyFishClient:
    def __init__(
        self, api_key: str, client: httpx.Client, *,
        search_limiter: RateLimiter | None = None,
        fetch_limiter: RateLimiter | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._key = api_key
        self._client = client
        self._search_limiter = search_limiter or SEARCH_LIMITER
        self._fetch_limiter = fetch_limiter or FETCH_LIMITER
        self._sleep = sleep

    def _json(self, resp: httpx.Response) -> dict:
        try:
            body = resp.json()
        except ValueError:
            raise ProviderError("200 response was not JSON") from None
        if not isinstance(body, dict):
            raise ProviderError("200 response was not a JSON object")
        return body

    def search(self, query: str, count: int = 5) -> list[dict]:
        """[{url, title, snippet}], trimmed to `count` here because the API has
        no count parameter."""
        self._search_limiter.acquire()
        resp = send_with_retry(
            self._client, build_search_request(query, self._key),
            key=self._key, sleep=self._sleep,
        )
        results = self._json(resp).get("results")
        if not isinstance(results, list):
            raise ProviderError("search response had no results list")
        out = [
            {"url": r["url"], "title": r.get("title") or "",
             "snippet": r.get("snippet") or ""}
            for r in results
            if isinstance(r, dict) and isinstance(r.get("url"), str) and r["url"]
        ]
        return out[:max(count, 0)]

    def fetch(
        self, urls: list[str], fmt: str = "html", links: bool = True, ttl: int = 0,
    ) -> dict:
        """{"results": [...], "errors": [...]}; per-url failures arrive in
        `errors` with a 200, so callers must check the result they need."""
        request = build_fetch_request(urls, self._key, fmt, links, ttl)
        self._fetch_limiter.acquire(len(urls))
        resp = send_with_retry(
            self._client, request, key=self._key, sleep=self._sleep,
        )
        body = self._json(resp)
        results, errors = body.get("results"), body.get("errors")
        return {
            "results": results if isinstance(results, list) else [],
            "errors": errors if isinstance(errors, list) else [],
        }


def default_client() -> TinyFishClient:
    """Production factory; tests monkeypatch it to inject a MockTransport.
    Raises ConfigError when the key is unset -- callers treat that like any
    other provider failure."""
    return TinyFishClient(require_env(KEY_ENV), httpx.Client())
