import pytest

from cybersauce import store
from cybersauce.config import (
    ConfigError,
    load_config,
    load_sources,
    require_env,
    source_from_candidate,
)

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


def test_repo_stories_memory_outlasts_a_news_cycle():
    """A major incident is re-covered for weeks. A story-memory window shorter
    than that lifecycle forgets the original mid-cycle, so late coverage is
    re-reported as fresh news (the 2026-08-14 Hugging Face think-piece). The
    shipped window must outlast a typical multi-week cycle."""
    import pathlib
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    cfg = load_config(repo_root)
    assert cfg.stories_retention_days >= 30


def test_repo_default_lookback_is_seven_hours():
    """Pins the shipped default window. It was raised from 6 to 7 hours with
    the publish-verification change; per-run overrides go through
    `cybersauce run --lookback-hours N`."""
    import pathlib

    repo_root = pathlib.Path(__file__).resolve().parents[1]
    cfg = load_config(repo_root)
    assert cfg.lookback_hours == 7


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


def test_accepted_candidates_merged_from_db(tmp_path):
    write(tmp_path, "sources.yaml", "sources:\n  - name: Feed A\n    url: https://a\n")
    conn = store.connect(tmp_path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO candidates (kind, handle, url, status, first_seen)"
                " VALUES ('twitter', '@newacct', 'https://x.com/newacct', 'accepted', '2026-07-01')"
            )
            conn.execute(
                "INSERT INTO candidates (kind, handle, url, status, first_seen)"
                " VALUES ('rss', 'spam.example', 'https://spam.example/feed', 'rejected', '2026-07-01')"
            )
        sources = load_sources(tmp_path, conn)
        assert [s.name for s in sources] == ["Feed A", "@newacct (X)"]
        assert sources[1].type == "nitter"
        assert sources[1].extra["handle"] == "newacct"
    finally:
        conn.close()


def test_source_from_candidate_kinds():
    rss = source_from_candidate("rss", "blog.example", "https://blog.example/feed")
    assert rss.type == "rss" and rss.enabled and rss.url == "https://blog.example/feed"
    reddit = source_from_candidate("reddit", "r/blueteamsec", "https://www.reddit.com/r/blueteamsec")
    assert reddit.type == "reddit" and reddit.extra["subreddit"] == "blueteamsec"
    twitter = source_from_candidate("twitter", "@intel", "https://x.com/intel")
    assert twitter.type == "nitter" and not twitter.enabled  # parked-disabled
    bluesky = source_from_candidate("bluesky", "@a.bsky.social", "https://bsky.app/profile/a")
    assert not bluesky.enabled  # no fetcher yet


def test_discovery_and_curation_defaults(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG)
    cfg = load_config(tmp_path)
    assert cfg.report_freshness_hours == 48
    assert cfg.items_retention_days == 90
    assert cfg.discovery["link_extraction"]["min_sightings"] == 1
    assert cfg.discovery["inbox"]["enabled"] is True
    assert cfg.curation["max_per_run"] == 10


def test_discovery_overrides_merge(tmp_path):
    write(
        tmp_path,
        "config.yaml",
        VALID_CONFIG
        + "report_freshness_hours: 24\ndiscovery:\n  link_extraction:\n    min_sightings: 3\n",
    )
    cfg = load_config(tmp_path)
    assert cfg.report_freshness_hours == 24
    assert cfg.discovery["link_extraction"] == {"enabled": True, "min_sightings": 3}
    assert cfg.discovery["inbox"]["enabled"] is True  # default kept


def test_unknown_discovery_adapter_rejected(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG + "discovery:\n  graph_crawl: {}\n")
    with pytest.raises(ConfigError, match="graph_crawl"):
        load_config(tmp_path)


def test_mdx_block_round_trip(tmp_path):
    write(
        tmp_path,
        "config.yaml",
        VALID_CONFIG + "mdx:\n  enabled: true\n  site_repo: ../site\n",
    )
    cfg = load_config(tmp_path)
    assert cfg.mdx == {"enabled": True, "site_repo": "../site"}


def test_mdx_block_absent_defaults_empty(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG)
    cfg = load_config(tmp_path)
    assert cfg.mdx == {}


def test_require_env(monkeypatch):
    monkeypatch.delenv("CYBERSAUCE_TEST_VAR", raising=False)
    with pytest.raises(ConfigError, match="CYBERSAUCE_TEST_VAR"):
        require_env("CYBERSAUCE_TEST_VAR")
    monkeypatch.setenv("CYBERSAUCE_TEST_VAR", "hello")
    assert require_env("CYBERSAUCE_TEST_VAR") == "hello"


def test_v03_defaults(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG)
    config = load_config(tmp_path)
    assert config.triage.enabled is True
    assert config.triage.batch_size == 50
    assert config.triage.noise_warn_rate == 0.3
    assert config.triage.noise_warn_min_items == 10
    assert config.publishing.publish_threshold == 7
    assert config.publishing.discard_threshold == 4
    assert config.publishing.cve_cvss_floor == 6.0
    assert config.enrichment.enabled is True
    assert config.enrichment.max_fetches_per_story == 5
    assert config.enrichment.nvd_enabled is True
    assert config.enrichment.nvd_max_per_run == 50
    assert config.enrichment.nvd_null_retry_hours == 24
    assert config.enrichment.nvd_deadline_seconds == 300
    assert config.stories_retention_days == 7
    assert "nytimes.com" in config.paywalled_domains


def test_v03_overrides(tmp_path):
    write(
        tmp_path,
        "config.yaml",
        VALID_CONFIG
        + "publishing:\n  publish_threshold: 5\npaywalled_domains:\n  - example.com\n",
    )
    config = load_config(tmp_path)
    assert config.publishing.publish_threshold == 5
    assert config.publishing.discard_threshold == 4  # merged, not replaced
    assert config.paywalled_domains == ["example.com"]


def test_unknown_section_key_is_a_config_error(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG + "publishing:\n  publish_treshold: 5\n")
    with pytest.raises(ConfigError, match="publish_treshold"):
        load_config(tmp_path)


def test_search_and_fetch_provider_defaults(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG)
    config = load_config(tmp_path)
    assert config.search == {"provider": "brave", "tinyfish_count": 5}
    assert config.enrichment.fetch_provider == "native"
    assert config.enrichment.tinyfish_fetch_daily_budget == 500


def test_search_and_fetch_provider_overrides_merge(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG
          + "search:\n  provider: tinyfish\n"
          + "enrichment:\n  fetch_provider: native+tinyfish_fallback\n"
          + "  tinyfish_fetch_daily_budget: 100\n")
    config = load_config(tmp_path)
    assert config.search == {"provider": "tinyfish", "tinyfish_count": 5}
    assert config.enrichment.fetch_provider == "native+tinyfish_fallback"
    assert config.enrichment.tinyfish_fetch_daily_budget == 100


def test_unknown_search_provider_is_a_config_error(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG + "search:\n  provider: tinyfsh\n")
    with pytest.raises(ConfigError, match="tinyfsh"):
        load_config(tmp_path)


def test_unknown_fetch_provider_is_a_config_error(tmp_path):
    write(tmp_path, "config.yaml", VALID_CONFIG + "enrichment:\n  fetch_provider: tinyfish\n")
    with pytest.raises(ConfigError, match="fetch_provider"):
        load_config(tmp_path)


def test_repo_sources_yaml_loads(tmp_path):
    """The shipped sources.yaml must parse: 47 RSS + tenable + 15 mastodon + 2 reddit + 16 nitter + KEV."""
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
    assert by_type == {
        "rss": 47,
        "tenable_connect": 1,
        "mastodon": 15,
        "reddit": 2,
        "nitter": 16,
        "kev": 1,
        "infratrust": 1,
        "wordpress": 1,
    }
    assert all(not s.enabled for s in sources if s.type == "nitter")
    load_config(root)


# --- typed section configs (models.py) --------------------------------------

def test_triage_config_defaults():
    from cybersauce.models import TriageConfig

    assert TriageConfig.from_dict({}) == TriageConfig()
    assert TriageConfig().batch_size == 50
    assert TriageConfig().update_cooldown_hours == 168.0
    assert TriageConfig().model is None


def test_section_config_coerces_yaml_scalars():
    from cybersauce.models import EnrichmentConfig, TriageConfig

    t = TriageConfig.from_dict({"batch_size": "25", "duplicate_similarity": "0.7"})
    assert t.batch_size == 25 and isinstance(t.batch_size, int)
    assert t.duplicate_similarity == 0.7
    e = EnrichmentConfig.from_dict({"nvd_deadline_seconds": 60})
    assert e.nvd_deadline_seconds == 60.0 and isinstance(e.nvd_deadline_seconds, float)


def test_section_config_rejects_unknown_keys():
    from cybersauce.models import PublishingConfig

    with pytest.raises(ValueError, match="publish_treshold"):
        PublishingConfig.from_dict({"publish_treshold": 5})


def test_section_config_rejects_uncoercible_values():
    from cybersauce.models import PublishingConfig

    with pytest.raises(ValueError, match="cve_cvss_floor"):
        PublishingConfig.from_dict({"cve_cvss_floor": "not-a-number"})


def test_shipped_config_needs_only_documented_keys():
    """Every API key the shipped config.yaml relies on must be listed in
    .env.example. A provider switched on without its key documented leaves a
    fresh clone silently degraded: the search adapter returns no results when
    its key is missing."""
    import pathlib

    import yaml

    repo_root = pathlib.Path(__file__).resolve().parents[1]
    raw = yaml.safe_load((repo_root / "config.yaml").read_text(encoding="utf-8"))
    documented = (repo_root / ".env.example").read_text(encoding="utf-8")
    search = (raw.get("search") or {}).get("provider", "brave")
    fetch = (raw.get("enrichment") or {}).get("fetch_provider", "native")
    needed = {"brave": "BRAVE_SEARCH_API_KEY", "tinyfish": "TINYFISH_API_KEY"}
    keys = {needed[search]}
    if "tinyfish" in fetch:
        keys.add("TINYFISH_API_KEY")
    missing = sorted(k for k in keys if f"{k}=" not in documented)
    assert not missing, f"config.yaml relies on undocumented keys: {missing}"
