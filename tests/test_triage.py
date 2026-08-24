"""Triage: title sanitization, LLM response parsing, malformed-output defaults."""
import dataclasses
import json
from datetime import datetime, timezone

import pytest

from cybersauce.pipeline import triage


def test_format_story_index_carries_first_reported_age():
    """Triage must see how old each already-reported story is, so it can tell a
    genuinely new story from late commentary on a weeks-old incident."""
    row = {
        "fingerprint": "hugging-face-autonomous-ai-attack",
        "headline": "Hugging Face Hacked in Autonomous AI Attack",
        "cve_ids": "[]",
        "first_reported": "2026-07-20T05:27:26+00:00",
    }
    now = datetime(2026, 8, 14, tzinfo=timezone.utc)
    line = triage.format_story_index([row], now)
    assert "hugging-face-autonomous-ai-attack" in line
    assert "2026-07-20" in line
    assert "24d" in line  # elapsed span floored to whole days; well past stale


def test_format_story_index_empty_is_none_sentinel():
    assert triage.format_story_index([], now=None) == "(none)"


def test_sanitize_title_url_becomes_summary_sentence():
    t = triage.sanitize_title(
        "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
        "Buffer overflow in FooCorp Widget allows RCE. More text.",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
    )
    assert t == "Buffer overflow in FooCorp Widget allows RCE."


def test_sanitize_title_empty_falls_back_to_slug():
    t = triage.sanitize_title("", "", "https://example.com/posts/big-breach-report")
    assert t == "big-breach-report"


def test_sanitize_title_normal_passthrough():
    assert triage.sanitize_title("Normal headline", "s", "https://x.test/a") == "Normal headline"


def test_sanitize_title_treats_no_title_as_absent():
    """Mastodon has no per-post title, so the RSS fetcher's default lands on
    every toot. It is a placeholder, not a headline."""
    t = triage.sanitize_title(
        "No Title",
        "Samsung has banned smart TV apps that enlist owners' connections. More.",
        "https://mastodon.social/@x/117033323332487017",
    )
    assert t == "Samsung has banned smart TV apps that enlist owners' connections."


@pytest.mark.parametrize("placeholder", ["No Title", "no title", "Untitled", "untitled item"])
def test_sanitize_title_placeholders_never_survive(placeholder):
    t = triage.sanitize_title(placeholder, "", "https://example.com/posts/big-breach")
    assert t == "big-breach"


def test_sanitize_title_clips_a_long_summary_on_a_word_boundary():
    """Link-dump toots have no sentence break at all; without a cap the whole
    300-char summary becomes the title."""
    summary = ("-Fake IRS letters target crypto users -INC adopts SonicWall zero-day "
               "-DarkSword spreads to eight groups -Far-right image board builds an "
               "AI doxing tool -New NullReceiver loader spotted in the wild")
    t = triage.sanitize_title("No Title", summary, "https://mastodon.social/@x/1")
    assert len(t) <= triage.TITLE_MAX_CHARS
    assert t.endswith("…")
    assert " " not in t[-2:]  # clipped at a word boundary, no dangling fragment
    assert summary.startswith(t[:-1].rstrip())


class FakeRow(dict):
    def __getitem__(self, k):
        return dict.__getitem__(self, k)


def _rows():
    return [
        FakeRow(key="k1", title="Ivanti EPMM exploited", summary="CVE-2026-4427 in the wild",
                source="BleepingComputer", link="https://b.test/1"),
        FakeRow(key="k2", title="Drone show in Shenzhen", summary="not security",
                source="BadFeed", link="https://b.test/2"),
    ]


def test_run_triage_parses_and_validates(monkeypatch):
    response = json.dumps({
        "i0": {"impact": 9, "cve_ids": ["CVE-2026-4427", "bogus"], "cluster": "ivanti-epmm",
                "kind": "exploit-activity", "low_coverage": False},
        "i1": {"impact": 0, "cve_ids": [], "cluster": "drone-show", "kind": "noise"},
    })
    monkeypatch.setattr(triage, "synthesize", lambda *a, **k: response)
    results = triage.run_triage(_rows(), [], _config())
    assert results["k1"].impact == 9
    assert results["k1"].cve_ids == ["CVE-2026-4427"]  # 'bogus' rejected by CVE_RE
    assert results["k1"].kind == "exploit-activity"
    assert results["k2"].kind == "noise"


def test_run_triage_malformed_gets_defaults(monkeypatch):
    monkeypatch.setattr(triage, "synthesize", lambda *a, **k: '{"i0": {"impact": "high"}}')
    results = triage.run_triage(_rows(), [], _config())
    assert results["k1"].impact == 5
    assert results["k1"].kind == "research"
    assert results["k2"].impact == 5          # entirely missing entry -> defaults
    assert results["k2"].cluster == "Drone show in Shenzhen"


def test_run_triage_clamps_and_whitelists(monkeypatch):
    response = json.dumps({
        "i0": {"impact": 15, "cve_ids": [], "cluster": "x", "kind": "not-a-kind"},
        "i1": {"impact": -3, "cve_ids": [], "cluster": "y", "kind": "cve"},
    })
    monkeypatch.setattr(triage, "synthesize", lambda *a, **k: response)
    results = triage.run_triage(_rows(), [], _config())
    assert results["k1"].impact == 10 and results["k1"].kind == "research"
    assert results["k2"].impact == 0


def _story(fingerprint, cve_ids=(), updated="2026-07-24T00:00:00+00:00"):
    return FakeRow(fingerprint=fingerprint, headline=fingerprint,
                   cve_ids=json.dumps(list(cve_ids)), last_updated=updated)


def test_run_triage_duplicate_fields(monkeypatch):
    response = json.dumps({
        "i0": {"impact": 8, "cve_ids": [], "cluster": "ivanti-epmm", "kind": "exploit-activity",
                "duplicate_of": "ivanti-epmm-zero-days", "material_update": True,
                "update_reason": "exploitation began"},
        "i1": {"impact": 0, "cve_ids": [], "cluster": "d", "kind": "noise"},
    })
    monkeypatch.setattr(triage, "synthesize", lambda *a, **k: response)
    index = [_story("ivanti-epmm-zero-days")]
    results = triage.run_triage(_rows(), index, _config())
    assert results["k1"].duplicate_of == "ivanti-epmm-zero-days"
    assert results["k1"].material_update is True


def test_run_triage_rejects_unknown_duplicate_fingerprint(monkeypatch):
    """A fingerprint the model invented must not suppress a real story."""
    response = json.dumps({
        "i0": {"impact": 8, "cve_ids": [], "cluster": "ivanti-epmm", "kind": "exploit-activity",
                "duplicate_of": "never-published-this", "material_update": True,
                "update_reason": "made up"},
    })
    monkeypatch.setattr(triage, "synthesize", lambda *a, **k: response)
    results = triage.run_triage(_rows(), [_story("ivanti-epmm-zero-days")], _config())
    assert results["k1"].duplicate_of is None
    assert results["k1"].material_update is False


def test_run_triage_sends_only_candidate_stories(monkeypatch):
    """The full index runs to hundreds of rows; only plausible ones are sent."""
    captured = {}

    def fake_synthesize(envelope, *a, **k):
        captured["envelope"] = f"{envelope.system}\n{envelope.user}"
        return "{}"

    monkeypatch.setattr(triage, "synthesize", fake_synthesize)
    index = [_story("ivanti-epmm-zero-days")] + [
        _story(f"unrelated-story-number-{i}") for i in range(200)
    ]
    triage.run_triage(_rows(), index, _config())
    assert "ivanti-epmm-zero-days" in captured["envelope"]
    assert "unrelated-story-number-7" not in captured["envelope"]


def test_run_triage_caps_candidate_index(monkeypatch):
    captured = {}

    def fake_synthesize(envelope, *a, **k):
        captured["envelope"] = f"{envelope.system}\n{envelope.user}"
        return "{}"

    monkeypatch.setattr(triage, "synthesize", fake_synthesize)
    # 50 stories that all share the token "ivanti" with row k1
    index = [_story(f"ivanti-epmm-variant-{i}") for i in range(50)]
    config = _config()
    config.triage = dataclasses.replace(config.triage, story_index_max=5)
    triage.run_triage(_rows(), index, config)
    sent = sum(1 for i in range(50) if f"ivanti-epmm-variant-{i}" in captured["envelope"])
    assert sent == 5


def test_build_clusters_groups_and_aggregates():
    rows = _rows()  # k1, k2
    results = {
        "k1": triage.TriageResult(impact=9, cve_ids=["CVE-2026-4427"], cluster="ivanti", kind="exploit-activity"),
        "k2": triage.TriageResult(impact=6, cve_ids=["CVE-2026-9999"], cluster="ivanti", kind="cve",
                                   material_update=True, duplicate_of="fp1", update_reason="new CVE"),
    }
    [cluster] = triage.build_clusters(rows, results)
    assert cluster.label == "ivanti"
    assert cluster.impact == 9
    assert cluster.kind == "exploit-activity"     # kind of max-impact member
    assert cluster.cve_ids == ["CVE-2026-4427", "CVE-2026-9999"]
    assert cluster.keys == ["k1", "k2"]
    assert cluster.is_update is True and cluster.update_reason == "new CVE"


def _config():
    from pathlib import Path
    from cybersauce.models import Config
    return Config(
        root=Path("."), slack_channel="C", model="m", base_url="http://llm.test",
        lookback_hours=6, timezone="UTC", nitter_enabled=False, nitter_instances=[],
        triage={"enabled": True, "batch_size": 50},
    )
