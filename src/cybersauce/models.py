"""Core data types shared across the workers."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

SOURCE_TYPES = {
    "rss",
    "mastodon",
    "reddit",
    "nitter",
    "tenable_connect",
    "kev",
    "infratrust",
    "wordpress",
}

# Platform kinds an Observation may carry. Twitter and bluesky candidates can
# be accepted before a fetcher exists — they merge parked-disabled.
PLATFORM_KINDS = {"rss", "reddit", "twitter", "mastodon", "bluesky"}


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
class Observation:
    """One piece of evidence that a potential source exists, emitted by a
    discovery adapter. Merged into candidates after screening."""
    kind: str        # one of PLATFORM_KINDS
    handle: str
    url: str         # canonical URL for the candidate
    provenance: str  # adapter name family: link | inbox | graph | endorsement | search
    evidence: str    # one human-readable line, e.g. "linked from <article url>"
    weight: float = 1.0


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
    report_freshness_hours: int = 48
    items_retention_days: int = 90
    # Per-adapter blocks, e.g. {"link_extraction": {"enabled": True,
    # "min_sightings": 1}, "inbox": {"enabled": True},
    # "search_results": {"enabled": True, "min_stories": 3}}
    discovery: dict = field(default_factory=dict)
    # {"max_per_run": 10, "history_days": 30, "title_similarity": 0.6,
    #  "model": optional override}
    curation: dict = field(default_factory=dict)
    # MDX publishing to the site's digest feed. Empty dict = disabled.
    # {"enabled": True, "site_repo": "../site", "model": optional override}
    mdx: dict = field(default_factory=dict)
    # Ingestion screening. {"enabled": True, "heuristics": {...},
    # "safeprompt": {...}} — see _DEFAULT_SCREEN in config.py.
    screen: dict = field(default_factory=dict)
    # v0.3 triage/publishing/enrichment; see _DEFAULT_* in config.py.
    triage: dict = field(default_factory=dict)
    publishing: dict = field(default_factory=dict)
    enrichment: dict = field(default_factory=dict)
    paywalled_domains: list[str] = field(default_factory=list)
    stories_retention_days: int = 7
