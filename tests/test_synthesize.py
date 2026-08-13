from datetime import datetime, timezone
from pathlib import Path

import pytest

from cybersauce.pipeline import synthesize as synth_mod
from cybersauce.pipeline.synthesize import clean_report
from cybersauce.report_context import (
    build_assembly_context,
    format_timestamp,
    items_to_json,
    load_template,
    render,
)
from cybersauce.segregation import Envelope

from conftest import make_config, make_item

ROOT = Path(__file__).resolve().parents[1]


def test_template_renders_all_placeholders():
    template = load_template(ROOT)
    context = build_assembly_context(
        story_blocks=["[kind: breach]\n🔥 9 | *Story 1*\nsummary text"],
        roundup_lines=["• *minor-story* (5) — <https://example.com/2|Feed 2>"],
        cve_roundup="`CVE-2026-0001` — CVSS —",
        timestamp=format_timestamp(
            datetime(2026, 7, 9, 20, 5, tzinfo=timezone.utc), "America/Los_Angeles"
        ),
        source_count="81",
    )
    rendered = render(template, context)
    for key in context:
        assert "{" + key + "}" not in rendered, f"unrendered placeholder {key}"
    assert "July 9, 2026 — 1:05 PM PDT" in rendered
    assert "Monitoring 81 sources" in rendered
    # The candidates machinery is gone from the report prompt entirely
    assert "PROPOSED NEW SOURCES" not in rendered
    assert "verdict" not in rendered.lower()


def test_render_leaves_unknown_braces_alone():
    assert render("keep {this} and fill {x}", {"x": "1"}) == "keep {this} and fill 1"


def test_format_timestamp_no_platform_codes():
    ts = format_timestamp(datetime(2026, 1, 5, 17, 7, tzinfo=timezone.utc), "America/Los_Angeles")
    assert ts == "January 5, 2026 — 9:07 AM PST"  # no zero-padded day/hour


def test_items_json_truncated_and_excludes_raw_html():
    items = [make_item(i) for i in range(500)]
    text = items_to_json(items)
    assert len(text) <= 28_000
    assert "raw_html" not in text


def test_synthesize_passes_max_tokens(monkeypatch):
    captured = {}

    class FakeCompletions:
        def create(self, **kwargs):
            captured.update(kwargs)

            class Msg:
                content = "ok"

            class Choice:
                message = Msg()

            class Resp:
                choices = [Choice()]

            return Resp()

    class FakeClient:
        def __init__(self, **kwargs):
            self.chat = type("Chat", (), {"completions": FakeCompletions()})()

    monkeypatch.setattr(synth_mod, "OpenAI", FakeClient)
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    env = Envelope(system="s", user="u")
    assert synth_mod.synthesize(env, make_config()) == "ok"
    assert captured["max_tokens"] == 3000  # default unchanged
    synth_mod.synthesize(env, make_config(), max_tokens=4000)
    assert captured["max_tokens"] == 4000


def _fake_client(resp, captured=None):
    class FakeCompletions:
        def create(self, **kwargs):
            if captured is not None:
                captured.update(kwargs)
            return resp

    class FakeClient:
        def __init__(self, **kwargs):
            self.chat = type("Chat", (), {"completions": FakeCompletions()})()

    return FakeClient


def test_synthesize_empty_response_error_carries_diagnostics(monkeypatch):
    class Details:
        reasoning_tokens = 4000

    class Usage:
        completion_tokens = 4000
        completion_tokens_details = Details()

    class Msg:
        content = ""

    class Choice:
        message = Msg()
        finish_reason = "length"

    class Resp:
        choices = [Choice()]
        usage = Usage()
        provider = "Novita"

    monkeypatch.setattr(synth_mod, "OpenAI", _fake_client(Resp()))
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    with pytest.raises(synth_mod.EmptyResponseError) as exc:
        synth_mod.synthesize(Envelope(system="s", user="u"), make_config())
    msg = str(exc.value)
    assert "LLM returned an empty response" in msg
    assert "finish_reason=length" in msg
    assert "provider=Novita" in msg
    assert "completion_tokens=4000" in msg
    assert "reasoning_tokens=4000" in msg
    assert "model=openai/gpt-4.1-mini" in msg


def test_synthesize_empty_response_tolerates_missing_diagnostics(monkeypatch):
    # A degraded provider may return a bare response: no usage, no
    # finish_reason, no provider. The error must still raise cleanly.
    class Msg:
        content = "   "

    class Choice:
        message = Msg()

    class Resp:
        choices = [Choice()]

    monkeypatch.setattr(synth_mod, "OpenAI", _fake_client(Resp()))
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    with pytest.raises(synth_mod.EmptyResponseError) as exc:
        synth_mod.synthesize(Envelope(system="s", user="u"), make_config())
    assert "LLM returned an empty response" in str(exc.value)


def test_synthesize_passes_reasoning_cap(monkeypatch):
    class Msg:
        content = "ok"

    class Choice:
        message = Msg()

    class Resp:
        choices = [Choice()]

    captured = {}
    monkeypatch.setattr(synth_mod, "OpenAI", _fake_client(Resp(), captured))
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    env = Envelope(system="s", user="u")
    synth_mod.synthesize(env, make_config(), reasoning={"max_tokens": 1000})
    assert captured["extra_body"] == {"reasoning": {"max_tokens": 1000}}
    captured.clear()
    synth_mod.synthesize(env, make_config())
    assert "extra_body" not in captured  # no reasoning arg -> param omitted


def test_clean_report_passthrough():
    assert clean_report("just a report, no json") == "just a report, no json"


def test_clean_report_strips_trailing_fence():
    text = 'report body\n\n```json\n{"verdicts": []}\n```'
    assert clean_report(text) == "report body"


def test_clean_report_strips_truncated_fence():
    # max_tokens cutoff mid-JSON: no closing fence at all. The garbage must
    # never reach the posted report.
    text = (
        "🔐 *CyberSauce Intel*\nreport body here\n\n"
        '```json\n{"verdicts": [{"url": "https://a.example", "verdict": "accept", "reason": "cut off mid-str'
    )
    cleaned = clean_report(text)
    assert cleaned == "🔐 *CyberSauce Intel*\nreport body here"
    assert "```" not in cleaned
