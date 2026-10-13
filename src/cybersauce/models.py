"""Core data types shared across the workers."""
from __future__ import annotations

import dataclasses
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


# --- typed config sections ---------------------------------------------------
# Field defaults here are THE defaults — config.py no longer carries a parallel
# _DEFAULT_* dict, and call sites no longer repeat them inline. from_dict
# rejects unknown keys and uncoercible values so a config.yaml typo fails at
# startup instead of being silently swallowed by dict.get().

_COERCERS = {"bool": bool, "int": int, "float": float}


def _from_dict(cls, section: str, data: dict):
    field_types = {f.name: f.type for f in dataclasses.fields(cls)}
    unknown = set(data) - set(field_types)
    if unknown:
        raise ValueError(
            f"{section}: unknown key(s): {', '.join(sorted(unknown))}"
        )
    kwargs = {}
    for name, value in data.items():
        coerce = _COERCERS.get(field_types[name])
        if coerce is None or value is None:
            kwargs[name] = value
            continue
        try:
            kwargs[name] = coerce(value)
        except (TypeError, ValueError) as e:
            raise ValueError(
                f"{section}.{name}: {value!r} is not a {field_types[name]}"
            ) from e
    return cls(**kwargs)


@dataclass(frozen=True)
class TriageConfig:
    enabled: bool = True
    model: str | None = None
    batch_size: int = 50
    noise_warn_rate: float = 0.3
    noise_warn_min_items: int = 10
    duplicate_similarity: float = 0.5
    duplicate_similarity_mixed: float = 0.6
    duplicate_cve_overlap: float = 0.5
    update_cooldown_hours: float = 168.0
    update_max_reports: int = 2
    story_index_max: int = 60

    @classmethod
    def from_dict(cls, data: dict) -> "TriageConfig":
        return _from_dict(cls, "triage", data)


@dataclass(frozen=True)
class PublishingConfig:
    publish_threshold: int = 7
    discard_threshold: int = 4
    cve_cvss_floor: float = 6.0

    @classmethod
    def from_dict(cls, data: dict) -> "PublishingConfig":
        return _from_dict(cls, "publishing", data)


@dataclass(frozen=True)
class EnrichmentConfig:
    enabled: bool = True
    model: str | None = None
    max_stories_per_section: int = 3
    max_fetches_per_story: int = 5
    max_source_age_days: int = 14
    nvd_enabled: bool = True
    nvd_max_per_run: int = 50
    nvd_null_retry_hours: int = 24
    nvd_deadline_seconds: float = 300.0
    cveorg_enabled: bool = True
    # Source-rate floors, per population. Split because the two differ by
    # more than 2x and CVE volume dominates the mix, so a blended rate cannot
    # move far enough to alarm -- which is how six spec violations shipped
    # under a blended count for a month. See
    # docs/superpowers/specs/2026-08-31-source-telemetry-baseline-design.md
    source_rate_floor_cve: float = 0.15
    source_rate_floor_noncve: float = 0.35
    # native | native+tinyfish_fallback (enum checked in config.load_config).
    # The fallback only fires after the native fetch fails; see
    # enrich.fetch_readable_with_fallback.
    fetch_provider: str = "native"
    # urls/day ceiling, well under TinyFish's 1000/day API cap so a bad day
    # degrades to native-only instead of hitting a 429 wall.
    tinyfish_fetch_daily_budget: int = 500

    @classmethod
    def from_dict(cls, data: dict) -> "EnrichmentConfig":
        return _from_dict(cls, "enrichment", data)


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
    # v0.3 triage/publishing/enrichment; defaults live on the dataclasses above.
    # Accepts a plain dict at construction (YAML block, test literal) and
    # coerces it in __post_init__; after construction these are always the
    # typed objects.
    triage: TriageConfig = field(default_factory=TriageConfig)
    publishing: PublishingConfig = field(default_factory=PublishingConfig)
    enrichment: EnrichmentConfig = field(default_factory=EnrichmentConfig)
    paywalled_domains: list[str] = field(default_factory=list)
    stories_retention_days: int = 7
    # Web-search provider: {"provider": "brave" | "tinyfish", "tinyfish_count": 5}.
    # Empty dict = Brave, as before the TinyFish provider existed.
    search: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.triage, dict):
            self.triage = TriageConfig.from_dict(self.triage)
        if isinstance(self.publishing, dict):
            self.publishing = PublishingConfig.from_dict(self.publishing)
        if isinstance(self.enrichment, dict):
            self.enrichment = EnrichmentConfig.from_dict(self.enrichment)
