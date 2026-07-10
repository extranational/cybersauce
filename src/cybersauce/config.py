"""Load config.yaml, sources.yaml, and secrets from the environment."""
from __future__ import annotations

import json
import os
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

# Keys read into Source fields directly; anything else lands in Source.extra.
_SOURCE_FIELDS = {"name", "type", "url", "enabled", "tags"}


def load_config(root: Path) -> Config:
    path = root / "config.yaml"
    if not path.exists():
        raise ConfigError(f"missing {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    missing = [k for k in _REQUIRED_KEYS if k not in data]
    if missing:
        raise ConfigError(f"config.yaml missing keys: {', '.join(missing)}")
    return Config(
        root=root,
        slack_channel=data["slack_channel"],
        model=data["model"],
        base_url=data["base_url"],
        lookback_hours=int(data["lookback_hours"]),
        timezone=data["timezone"],
        nitter_enabled=bool(data["nitter_enabled"]),
        nitter_instances=list(data["nitter_instances"]),
    )


def load_sources(root: Path) -> list[Source]:
    """sources.yaml plus any discovery-accepted sources from state/discovered.json."""
    path = root / "sources.yaml"
    if not path.exists():
        raise ConfigError(f"missing {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = data.get("sources", [])
    sources = [_parse_source(e, i) for i, e in enumerate(entries)]
    sources.extend(_discovered_sources(root))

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


def _discovered_sources(root: Path) -> list[Source]:
    path = root / "state" / "discovered.json"
    if not path.exists():
        return []
    state = json.loads(path.read_text(encoding="utf-8"))
    out: list[Source] = []
    for entry in state.values():
        if entry.get("status") != "accepted" or "source" not in entry:
            continue
        out.append(_parse_source(entry["source"], -1))
    return out


def require_env(name: str) -> str:
    """Fetch a secret at the point of use so dry-run/fetch work without creds."""
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"environment variable {name} is not set")
    return value
