from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

from cybersauce import cli
from cybersauce.models import Config


def _config(tmp_path: Path) -> Config:
    return Config(
        root=tmp_path,
        slack_channel="C1",
        model="model",
        base_url="https://example.test",
        lookback_hours=6,
        timezone="UTC",
        nitter_enabled=False,
        nitter_instances=[],
    )


def _stub_runtime(monkeypatch, tmp_path: Path) -> Config:
    config = _config(tmp_path)
    conn = sqlite3.connect(":memory:")
    monkeypatch.setattr(cli, "load_config", lambda root: config)
    monkeypatch.setattr(cli.store, "connect", lambda root: conn)
    monkeypatch.setattr(cli, "load_sources", lambda root, db: [])
    return config


def test_run_lookback_hours_overrides_config(monkeypatch, tmp_path):
    config = _stub_runtime(monkeypatch, tmp_path)
    observed = {}

    def fake_run(sources, cfg, conn, dry_run):
        observed["hours"] = cfg.lookback_hours
        return 0

    monkeypatch.setattr(cli, "cmd_run", fake_run)
    monkeypatch.setattr(
        sys,
        "argv",
        ["cybersauce", "--root", str(tmp_path), "run", "--lookback-hours", "36"],
    )

    assert cli.main() == 0
    assert observed["hours"] == 36
    assert config.lookback_hours == 36


def test_fetch_lookback_hours_overrides_config(monkeypatch, tmp_path):
    _stub_runtime(monkeypatch, tmp_path)
    observed = {}

    def fake_fetch(sources, cfg, conn, only):
        observed["hours"] = cfg.lookback_hours
        return 0

    monkeypatch.setattr(cli, "cmd_fetch", fake_fetch)
    monkeypatch.setattr(
        sys,
        "argv",
        ["cybersauce", "--root", str(tmp_path), "fetch", "--lookback-hours", "24"],
    )

    assert cli.main() == 0
    assert observed["hours"] == 24


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "nope"])
def test_lookback_hours_rejects_non_positive_integers(monkeypatch, value):
    monkeypatch.setattr(
        sys, "argv", ["cybersauce", "run", "--lookback-hours", value]
    )
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
