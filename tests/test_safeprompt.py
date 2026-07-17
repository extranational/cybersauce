"""SafePrompt engine: hosted second opinion that can never break the pipeline."""
import httpx
import pytest

from cybersauce import screen, store
from cybersauce.screen.safeprompt import SafePromptScreener

from conftest import make_config, make_item

FIELDS = {"title": "A story", "summary": "some content"}


def make_engine(handler, cfg_overrides=None):
    cfg = {**make_config().screen}
    sp = {"enabled": True, "timeout_seconds": 5, "weight": 2.0, "user_ip": "127.0.0.1"}
    sp.update(cfg_overrides or {})
    cfg["safeprompt"] = sp
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return SafePromptScreener(cfg, api_key="sk-test", client=client)


def test_unsafe_response_yields_weighted_soft_signal():
    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        captured["key"] = request.headers.get("X-API-Key")
        captured["ip"] = request.headers.get("X-User-IP")
        return httpx.Response(
            200,
            json={
                "safe": False,
                "confidence": 0.97,
                "threats": ["prompt_injection"],
                "reasoning": "detected role manipulation",
            },
        )

    result = make_engine(handler).scan(FIELDS, kind="item")
    assert result.error is None
    assert len(result.signals) == 1
    sig = result.signals[0]
    assert sig.name == "safeprompt_unsafe"
    assert sig.severity == "soft"
    assert sig.weight == 2.0
    assert "prompt_injection" in sig.excerpt
    assert captured["url"] == "https://api.safeprompt.dev/api/v1/validate"
    assert captured["key"] == "sk-test"
    assert captured["ip"] == "127.0.0.1"


def test_safe_response_yields_no_signal():
    def handler(request):
        return httpx.Response(200, json={"safe": True, "confidence": 0.99, "threats": []})

    result = make_engine(handler).scan(FIELDS, kind="item")
    assert result.signals == [] and result.error is None


def test_server_error_degrades_without_exception():
    def handler(request):
        return httpx.Response(500, text="boom")

    result = make_engine(handler).scan(FIELDS, kind="item")
    assert result.signals == []
    assert "500" in result.error


def test_connect_error_degrades_without_exception():
    def handler(request):
        raise httpx.ConnectError("connection refused")

    result = make_engine(handler).scan(FIELDS, kind="item")
    assert result.signals == []
    assert "connection refused" in result.error


def test_malformed_response_degrades():
    def handler(request):
        return httpx.Response(200, json={"unexpected": "shape"})

    result = make_engine(handler).scan(FIELDS, kind="item")
    assert result.signals == []
    assert result.error


def test_observations_are_never_sent():
    def handler(request):
        raise AssertionError("SafePrompt must not be called for observations")

    result = make_engine(handler).scan(
        {"handle": "@h", "url": "https://x.example", "evidence": "e"},
        kind="observation",
    )
    assert result.signals == [] and result.error is None


def test_prompt_truncated_and_raw_html_excluded():
    captured = {}

    def handler(request):
        import json

        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"safe": True, "threats": []})

    fields = {"title": "t", "summary": "s" * 20_000, "raw_html": "<b>NEVER-SENT</b>"}
    make_engine(handler).scan(fields, kind="item")
    prompt = captured["body"]["prompt"]
    assert len(prompt) <= 8_100
    assert "NEVER-SENT" not in prompt


def test_missing_key_disables_engine_pipeline_still_promotes(conn, monkeypatch):
    monkeypatch.delenv("SAFEPROMPT_API_KEY", raising=False)
    config = make_config(screen={"enabled": True})
    engines = screen._build_engines(config)
    assert not any(e.name == "safeprompt" for e in engines)
    keys = store.insert_raw_items(conn, [make_item(1)])
    assert screen.screen_items(conn, keys, config) == keys


def test_key_present_enables_engine(monkeypatch):
    monkeypatch.setenv("SAFEPROMPT_API_KEY", "sk-live")
    engines = screen._build_engines(make_config(screen={"enabled": True}))
    assert any(e.name == "safeprompt" for e in engines)


def test_config_disabled_wins_over_key(monkeypatch):
    monkeypatch.setenv("SAFEPROMPT_API_KEY", "sk-live")
    config = make_config(screen={"enabled": True, "safeprompt": {"enabled": False}})
    engines = screen._build_engines(config)
    assert not any(e.name == "safeprompt" for e in engines)
