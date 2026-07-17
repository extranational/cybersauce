"""Shared test helpers."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from cybersauce import store
from cybersauce.models import Config, Item

# Generous lookback so static fixtures don't age out of tests.
FIVE_YEARS_HOURS = 24 * 365 * 5


def make_config(**overrides) -> Config:
    defaults = dict(
        root=Path("."),
        slack_channel="C123",
        model="openai/gpt-4.1-mini",
        base_url="https://openrouter.ai/api/v1",
        lookback_hours=FIVE_YEARS_HOURS,
        timezone="America/Los_Angeles",
        nitter_enabled=True,
        nitter_instances=["nitter.one", "nitter.two"],
        discovery={
            "link_extraction": {"enabled": True, "min_sightings": 2},
            "inbox": {"enabled": True},
        },
        curation={"max_per_run": 10, "history_days": 30, "title_similarity": 0.6},
    )
    defaults.update(overrides)
    return Config(**defaults)


def make_item(n: int = 1, **overrides) -> Item:
    defaults = dict(
        source=f"Feed {n}",
        title=f"Story {n}",
        link=f"https://example.com/{n}",
        summary="summary text",
        raw_html="<p>summary text</p>",
        published=datetime(2026, 7, 9, 12, 0, tzinfo=timezone.utc),
    )
    defaults.update(overrides)
    return Item(**defaults)


def make_client(handler) -> httpx.AsyncClient:
    """A MockTransport client mirroring the house client's settings."""
    from cybersauce import fetchers

    return httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        follow_redirects=True,
        headers={"User-Agent": fetchers.UA},
    )


@pytest.fixture(autouse=True)
def _no_safeprompt_key(monkeypatch):
    """Tests are network-free: never let a real key enable the hosted engine."""
    monkeypatch.delenv("SAFEPROMPT_API_KEY", raising=False)


@pytest.fixture
def conn(tmp_path):
    connection = store.connect(tmp_path)
    yield connection
    connection.close()
