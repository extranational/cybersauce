from datetime import datetime, timezone
from pathlib import Path

from cybersauce.models import Candidate, Config, Item
from cybersauce.pipeline.synthesize import parse_response
from cybersauce.report_context import (
    build_context,
    format_timestamp,
    items_to_json,
    load_template,
    render,
)

ROOT = Path(__file__).resolve().parents[1]


def make_config() -> Config:
    return Config(
        root=ROOT,
        slack_channel="C123",
        model="openai/gpt-4.1-mini",
        base_url="https://openrouter.ai/api/v1",
        lookback_hours=6,
        timezone="America/Los_Angeles",
        nitter_enabled=False,
        nitter_instances=[],
    )


def make_item(n: int) -> Item:
    return Item(
        source=f"Feed {n}",
        title=f"Story {n}",
        link=f"https://example.com/{n}",
        summary="summary text",
        raw_html="<p>summary text</p>",
        published=datetime(2026, 7, 9, 12, 0, tzinfo=timezone.utc),
    )


def test_template_renders_all_placeholders():
    template = load_template(ROOT)
    context = build_context(
        items=[make_item(1)],
        errors=["Feed X: timeout"],
        candidates=[
            Candidate(kind="twitter", handle="@intel", url="https://x.com/intel",
                      sightings=["https://a.example/1", "https://b.example/2"]),
        ],
        skipped_count=4,
        source_count=81,
        config=make_config(),
        now=datetime(2026, 7, 9, 20, 5, tzinfo=timezone.utc),
    )
    rendered = render(template, context)
    for key in context:
        assert "{" + key + "}" not in rendered, f"unrendered placeholder {key}"
    assert "July 9, 2026 — 1:05 PM PDT" in rendered
    assert "Monitoring 81 sources" in rendered
    assert "(4 already-seen items filtered out)" in rendered
    assert "@intel" in rendered
    # The verdict-format example's literal JSON braces must survive rendering
    assert '{"verdicts":' in rendered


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


def test_parse_response_well_formed():
    text = (
        "🔐 *CyberSauce Intel*\nreport body here\n\n"
        '```json\n{"verdicts": [{"url": "https://x.com/a", "verdict": "accept", "reason": "solid"}]}\n```'
    )
    report, verdicts = parse_response(text)
    assert report.endswith("report body here")
    assert verdicts == [{"url": "https://x.com/a", "verdict": "accept", "reason": "solid"}]


def test_parse_response_empty_verdicts():
    report, verdicts = parse_response('body\n```json\n{"verdicts": []}\n```')
    assert report == "body" and verdicts == []


def test_parse_response_missing_fence():
    report, verdicts = parse_response("just a report, no json")
    assert report == "just a report, no json" and verdicts == []


def test_parse_response_malformed_json():
    report, verdicts = parse_response('body\n```json\n{"verdicts": [oops\n}\n```')
    # malformed fence: report still usable, no verdicts
    assert "body" in report and verdicts == []


def test_parse_response_sentinel():
    report, verdicts = parse_response('NO_RELEVANT_ITEMS\n```json\n{"verdicts": []}\n```')
    assert report == "NO_RELEVANT_ITEMS" and verdicts == []


def test_parse_response_truncated_fence_stripped():
    # max_tokens cutoff mid-JSON: no closing fence at all. The garbage must
    # never reach the posted report.
    text = (
        "🔐 *CyberSauce Intel*\nreport body here\n\n"
        '```json\n{"verdicts": [{"url": "https://a.example", "verdict": "accept", "reason": "cut off mid-str'
    )
    report, verdicts = parse_response(text)
    assert report == "🔐 *CyberSauce Intel*\nreport body here"
    assert verdicts == []
    assert "```" not in report


def test_no_candidates_renders_absent_not_blank_placeholder():
    template = load_template(ROOT)
    context = build_context(
        items=[make_item(1)],
        errors=[],
        candidates=[],
        skipped_count=0,
        source_count=80,
        config=make_config(),
        now=datetime(2026, 7, 9, 20, 5, tzinfo=timezone.utc),
    )
    rendered = render(template, context)
    # The instructions always name the section generically; what must be
    # absent is the actual candidates_block content (the list itself).
    assert "judge each in your verdicts block" not in rendered
    assert "sighted in:" not in rendered
    assert '{"verdicts": []}' in rendered  # fallback instruction text still present
