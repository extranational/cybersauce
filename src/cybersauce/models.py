"""Core data types shared across the pipeline."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

SOURCE_TYPES = {"rss", "mastodon", "reddit", "nitter", "tenable_connect"}


@dataclass
class Item:
    source: str
    title: str
    link: str
    summary: str
    raw_html: str
    published: datetime | None


@dataclass
class Source:
    name: str
    type: str
    url: str = ""
    enabled: bool = True
    tags: list[str] = field(default_factory=list)
    # Type-specific settings, e.g. {"handle": "GossiTheDog"} for nitter,
    # {"subreddit": "netsec"} for reddit.
    extra: dict = field(default_factory=dict)


@dataclass
class Candidate:
    kind: str  # "twitter" | "reddit" | "rss"
    handle: str
    url: str
    sightings: list[str] = field(default_factory=list)  # distinct article URLs
    first_seen: str = ""
    status: str = "seen"  # seen | pending | accepted | rejected


@dataclass
class Config:
    root: Path
    slack_channel: str
    model: str
    base_url: str
    lookback_hours: int
    timezone: str
    nitter_enabled: bool
    nitter_instances: list[str]
