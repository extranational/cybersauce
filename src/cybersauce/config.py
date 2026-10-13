"""Load config.yaml, sources.yaml, and secrets from the environment."""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import yaml

from cybersauce.models import SOURCE_TYPES, Config, Source


class ConfigError(Exception):
    pass


_REQUIRED_KEYS = (
    "slack_channel",
    "model",
    "base_url",
    "lookback_hours",
    "timezone",
    "nitter_enabled",
    "nitter_instances",
)

# Adapters the discovery: section may reference. Kept static (rather than
# importing the adapter registry) so config loading stays import-light.
KNOWN_ADAPTERS = {"link_extraction", "inbox", "search_results"}

# Keys read into Source fields directly; anything else lands in Source.extra.
_SOURCE_FIELDS = {"name", "type", "url", "enabled", "tags"}

_DEFAULT_DISCOVERY = {
    "link_extraction": {"enabled": True, "min_sightings": 1},
    "inbox": {"enabled": True},
    "search_results": {
        "enabled": True,
        "min_stories": 3,
        "resolve_retry_hours": 24,
        "max_resolutions_per_run": 10,
    },
}

_DEFAULT_CURATION = {
    "max_per_run": 10,
    "history_days": 30,
    "title_similarity": 0.6,
}

_DEFAULT_SCREEN = {
    "enabled": True,
    "heuristics": {
        "quarantine_score": 3.0,
        "max_scan_chars": 262_144,
        "allow_patterns": [],
    },
    "safeprompt": {
        "enabled": True,
        "timeout_seconds": 5,
        "weight": 2.0,
        "deadline_seconds": 600,
        "user_ip": "127.0.0.1",
    },
}

_DEFAULT_SEARCH = {"provider": "brave", "tinyfish_count": 5}

# Enum-valued keys, checked at load so a typo fails at startup rather than
# silently selecting the default provider.
SEARCH_PROVIDERS = ("brave", "tinyfish")
FETCH_PROVIDERS = ("native", "native+tinyfish_fallback")

_DEFAULT_PAYWALLED = [
    "nytimes.com",
    "wsj.com",
    "ft.com",
    "bloomberg.com",
    "theinformation.com",
    "washingtonpost.com",
    "economist.com",
]


def load_config(root: Path) -> Config:
    path = root / "config.yaml"
    if not path.exists():
        raise ConfigError(f"missing {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    missing = [k for k in _REQUIRED_KEYS if k not in data]
    if missing:
        raise ConfigError(f"config.yaml missing keys: {', '.join(missing)}")

    discovery = {**_DEFAULT_DISCOVERY}
    for name, block in (data.get("discovery") or {}).items():
        if name not in KNOWN_ADAPTERS:
            raise ConfigError(
                f"discovery: unknown adapter {name!r}"
                f" (known: {', '.join(sorted(KNOWN_ADAPTERS))})"
            )
        discovery[name] = {**discovery.get(name, {}), **(block or {})}

    curation = {**_DEFAULT_CURATION, **(data.get("curation") or {})}

    screen_cfg = {**_DEFAULT_SCREEN}
    for name, block in (data.get("screen") or {}).items():
        if isinstance(block, dict) and isinstance(screen_cfg.get(name), dict):
            screen_cfg[name] = {**screen_cfg[name], **block}
        else:
            screen_cfg[name] = block

    search_cfg = {**_DEFAULT_SEARCH, **(data.get("search") or {})}
    if search_cfg["provider"] not in SEARCH_PROVIDERS:
        raise ConfigError(
            f"search.provider: unknown provider {search_cfg['provider']!r}"
            f" (known: {', '.join(SEARCH_PROVIDERS)})"
        )
    fetch_provider = (data.get("enrichment") or {}).get("fetch_provider", "native")
    if fetch_provider not in FETCH_PROVIDERS:
        raise ConfigError(
            f"enrichment.fetch_provider: unknown provider {fetch_provider!r}"
            f" (known: {', '.join(FETCH_PROVIDERS)})"
        )

    paywalled = data.get("paywalled_domains")
    paywalled = list(paywalled) if paywalled is not None else list(_DEFAULT_PAYWALLED)

    try:
        return Config(
            root=root,
            slack_channel=data["slack_channel"],
            model=data["model"],
            base_url=data["base_url"],
            lookback_hours=int(data["lookback_hours"]),
            timezone=data["timezone"],
            nitter_enabled=bool(data["nitter_enabled"]),
            nitter_instances=list(data["nitter_instances"]),
            report_freshness_hours=int(data.get("report_freshness_hours", 48)),
            items_retention_days=int(data.get("items_retention_days", 90)),
            discovery=discovery,
            curation=curation,
            mdx=dict(data.get("mdx") or {}),
            screen=screen_cfg,
            triage=data.get("triage") or {},
            publishing=data.get("publishing") or {},
            enrichment=data.get("enrichment") or {},
            paywalled_domains=paywalled,
            stories_retention_days=int(data.get("stories_retention_days", 7)),
            search=search_cfg,
        )
    except ValueError as e:
        raise ConfigError(str(e)) from e


def load_sources(root: Path, conn: sqlite3.Connection | None = None) -> list[Source]:
    """sources.yaml plus any human-accepted candidates from the database."""
    path = root / "sources.yaml"
    if not path.exists():
        raise ConfigError(f"missing {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = data.get("sources", [])
    sources = [_parse_source(e, i) for i, e in enumerate(entries)]
    if conn is not None:
        sources.extend(_accepted_sources(conn))

    seen: set[str] = set()
    for s in sources:
        if s.name in seen:
            raise ConfigError(f"duplicate source name: {s.name!r}")
        seen.add(s.name)
    return sources


def _parse_source(entry: dict, index: int) -> Source:
    if not isinstance(entry, dict):
        raise ConfigError(f"sources[{index}] is not a mapping")
    name = entry.get("name")
    if not name:
        raise ConfigError(f"sources[{index}] has no name")
    type_ = entry.get("type", "rss")
    if type_ not in SOURCE_TYPES:
        raise ConfigError(
            f"source {name!r}: unknown type {type_!r} (known: {', '.join(sorted(SOURCE_TYPES))})"
        )
    extra = {k: v for k, v in entry.items() if k not in _SOURCE_FIELDS}
    return Source(
        name=name,
        type=type_,
        url=entry.get("url", ""),
        enabled=bool(entry.get("enabled", True)),
        tags=list(entry.get("tags", [])),
        extra=extra,
    )


def _accepted_sources(conn: sqlite3.Connection) -> list[Source]:
    from cybersauce import store  # local import to avoid a cycle

    return [
        source_from_candidate(row["kind"], row["handle"], row["url"])
        for row in store.accepted_candidates(conn)
    ]


def source_from_candidate(kind: str, handle: str, url: str) -> Source:
    """Provisional Source record for a candidate: used both for accepted
    candidates joining the live source list and for curation history fetches.
    Platforms without a working fetcher merge parked-disabled."""
    if kind == "twitter":
        bare = handle.lstrip("@")
        return Source(
            name=f"@{bare} (X)",
            type="nitter",
            enabled=False,  # only viable when nitter rotation is on
            extra={"handle": bare, "discovered": True},
        )
    if kind == "reddit":
        return Source(
            name=handle,  # "r/sub"
            type="reddit",
            extra={"subreddit": handle.removeprefix("r/"), "discovered": True},
        )
    if kind == "mastodon":
        return Source(
            name=f"{handle} (Mastodon)",
            type="mastodon",
            url=url,
            extra={"discovered": True},
        )
    if kind == "bluesky":
        return Source(
            name=f"{handle} (Bluesky)",
            type="rss",  # no bluesky fetcher yet
            url=url,
            enabled=False,
            extra={"discovered": True},
        )
    return Source(
        name=f"{handle} (discovered)",
        type="rss",
        url=url,
        extra={"discovered": True},
    )


def require_env(name: str) -> str:
    """Fetch a secret at the point of use so dry-run/fetch work without creds."""
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"environment variable {name} is not set")
    return value
