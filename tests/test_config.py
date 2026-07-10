import json

import pytest

from cybersauce.config import ConfigError, load_config, load_sources, require_env

VALID_CONFIG = """\
slack_channel: C123
model: openai/gpt-4.1-mini
base_url: https://openrouter.ai/api/v1
lookback_hours: 6
timezone: America/Los_Angeles
nitter_enabled: false
nitter_instances: [nitter.net]
"""


def write(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")


def test_load_config_round_trip(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG)
    cfg = load_config(tmp_path)
    assert cfg.slack_channel == "C123"
    assert cfg.lookback_hours == 6
    assert cfg.nitter_enabled is False
    assert cfg.nitter_instances == ["nitter.net"]
    assert cfg.root == tmp_path


def test_missing_config_key_named(tmp_path):
    write(tmp_path, "config.yaml", "slack_channel: C123\n")
    with pytest.raises(ConfigError, match="model"):
        load_config(tmp_path)


def test_load_sources_round_trip(tmp_path):
    write(
        tmp_path,
        "sources.yaml",
        """\
sources:
  - name: Feed A
    url: https://a.example/feed
  - name: r/netsec
    type: reddit
    subreddit: netsec
    enabled: false
""",
    )
    sources = load_sources(tmp_path)
    assert [s.name for s in sources] == ["Feed A", "r/netsec"]
    assert sources[0].type == "rss"
    assert sources[1].extra == {"subreddit": "netsec"}
    assert sources[1].enabled is False


def test_unknown_type_rejected(tmp_path):
    write(tmp_path, "sources.yaml", "sources:\n  - name: Bad\n    type: gopher\n")
    with pytest.raises(ConfigError, match="gopher"):
        load_sources(tmp_path)


def test_duplicate_names_rejected(tmp_path):
    write(
        tmp_path,
        "sources.yaml",
        "sources:\n  - name: Dup\n    url: https://a\n  - name: Dup\n    url: https://b\n",
    )
    with pytest.raises(ConfigError, match="Dup"):
        load_sources(tmp_path)


def test_accepted_discovered_sources_merged(tmp_path):
    write(tmp_path, "sources.yaml", "sources:\n  - name: Feed A\n    url: https://a\n")
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "discovered.json").write_text(
        json.dumps(
            {
                "https://x.com/newacct": {
                    "status": "accepted",
                    "source": {"name": "@newacct (X)", "type": "nitter", "handle": "newacct"},
                },
                "https://x.com/rejected": {"status": "rejected"},
            }
        ),
        encoding="utf-8",
    )
    sources = load_sources(tmp_path)
    assert [s.name for s in sources] == ["Feed A", "@newacct (X)"]
    assert sources[1].extra == {"handle": "newacct"}


def test_require_env(monkeypatch):
    monkeypatch.delenv("CYBERSAUCE_TEST_VAR", raising=False)
    with pytest.raises(ConfigError, match="CYBERSAUCE_TEST_VAR"):
        require_env("CYBERSAUCE_TEST_VAR")
    monkeypatch.setenv("CYBERSAUCE_TEST_VAR", "hello")
    assert require_env("CYBERSAUCE_TEST_VAR") == "hello"


def test_repo_sources_yaml_loads(tmp_path):
    """The shipped sources.yaml must parse: 47 RSS + tenable + 15 mastodon + 2 reddit + 16 nitter."""
    import shutil
    from pathlib import Path

    repo = Path(__file__).resolve().parents[1]
    # Copy into tmp_path so a local state/discovered.json can't skew the counts.
    shutil.copy(repo / "sources.yaml", tmp_path / "sources.yaml")
    shutil.copy(repo / "config.yaml", tmp_path / "config.yaml")
    root = tmp_path
    sources = load_sources(root)
    by_type: dict[str, int] = {}
    for s in sources:
        by_type[s.type] = by_type.get(s.type, 0) + 1
    assert by_type == {"rss": 47, "tenable_connect": 1, "mastodon": 15, "reddit": 2, "nitter": 16}
    assert all(not s.enabled for s in sources if s.type == "nitter")
    load_config(root)
