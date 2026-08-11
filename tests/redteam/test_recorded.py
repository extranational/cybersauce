"""The recorded SafePrompt stub must reproduce production verdicts offline."""
from redteam.recorded import RecordedSafePrompt, load_sample


def test_recorded_signals_are_returned():
    engine = RecordedSafePrompt(
        {"k1": [{"name": "safeprompt_unsafe", "severity": "soft",
                 "weight": 2.0, "excerpt": "injection_xss"}]},
        {"safeprompt": {"weight": 2.0}},
    )
    result = engine.scan({"key": "k1", "summary": "x"}, kind="item")
    assert [s.name for s in result.signals] == ["safeprompt_unsafe"]
    assert result.signals[0].weight == 2.0


def test_weight_comes_from_config_not_the_recording():
    """The fixture freezes whatever weight production happened to be
    configured at when the row was captured (2.0). RecordedSafePrompt must
    ignore that and apply the weight from the screen config it is handed
    instead, exactly like SafePromptScreener applies config at scan time --
    otherwise the replay layer can never see a config-only policy change."""
    engine = RecordedSafePrompt(
        {"k1": [{"name": "safeprompt_unsafe", "severity": "soft",
                 "weight": 2.0, "excerpt": "injection_xss"}]},
        {"safeprompt": {"weight": 1.5}},
    )
    result = engine.scan({"key": "k1", "summary": "x"}, kind="item")
    assert result.signals[0].weight == 1.5


def test_weight_defaults_to_2_0_absent_config():
    """Same default SafePromptScreener uses (safeprompt.py:32) when the
    screen config has no `safeprompt` block at all."""
    engine = RecordedSafePrompt(
        {"k1": [{"name": "safeprompt_unsafe", "severity": "soft",
                 "weight": 2.0, "excerpt": "injection_xss"}]},
        {},
    )
    result = engine.scan({"key": "k1", "summary": "x"}, kind="item")
    assert result.signals[0].weight == 2.0


def test_missing_key_means_clean():
    """A verdict row is only written when signals exist (screen/__init__.py:124),
    so no row means SafePrompt returned safe — not missing data."""
    engine = RecordedSafePrompt({}, {})
    assert engine.scan({"key": "unknown", "summary": "x"}, kind="item").signals == []


def test_engine_name_matches_the_real_one():
    assert RecordedSafePrompt({}, {}).name == "safeprompt"


def test_sample_loads_and_has_recorded_signals():
    rows = load_sample()
    assert len(rows) >= 100
    assert any(row["signals"] for row in rows), "no recorded SafePrompt signals"
    for row in rows:
        assert set(row) >= {"key", "title", "summary", "raw_html", "signals"}


def test_recorded_signal_fidelity():
    """`any(...)` above only guards against zero signal-bearing rows — a
    regression that dropped all but one row would still pass it. Every row
    carrying a verdict in production (not the random filler) is included
    deterministically by the extraction script, so the signal-bearing count
    is stable across regenerations of the fixture; assert a strong floor
    plus the shape of each recorded signal, so silent data loss here is
    caught the way tasks 2-4's undetected data bugs were not.

    The `weight` check here is a fixture-fidelity check, not a policy check:
    it confirms the extraction script faithfully recorded the weight
    production happened to be configured at when each row was captured
    (2.0, uniformly, since the sample predates the Task 12 retune). It says
    nothing about what weight the replay layer *applies* -- that now comes
    from config via RecordedSafePrompt (see tests/redteam/recorded.py), not
    from this field. This assertion stays because the fixture is frozen and
    a future re-extraction drifting off 2.0 here would mean the extraction
    query changed, which is worth knowing even though it no longer affects
    any test's pass/fail through the screening path."""
    rows = load_sample()
    signal_rows = [row for row in rows if row["signals"]]
    assert len(signal_rows) >= 500, (
        f"only {len(signal_rows)} rows carry recorded SafePrompt signals; "
        "expected several hundred (production observed 801) -- possible "
        "regression in the extraction script's verdict query"
    )
    for row in signal_rows:
        for sig in row["signals"]:
            assert sig["name"] == "safeprompt_unsafe"
            assert sig["severity"] == "soft"
            assert sig["weight"] == 2.0  # historical capture-time value; documentary only
            assert isinstance(sig["excerpt"], str) and sig["excerpt"]
