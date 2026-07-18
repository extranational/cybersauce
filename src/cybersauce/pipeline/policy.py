"""Publication policy: the impact gate and two-tier cadence (spec §3).
Breaking posts any run; one roundup per day at/after roundup_hour local;
sub-floor clusters are never published."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

from cybersauce import store
from cybersauce.models import Config
from cybersauce.pipeline.triage import Cluster

ROUNDUP_KV_KEY = "last_roundup_date"


@dataclass
class PolicyResult:
    breaking: list[Cluster] = field(default_factory=list)
    midtier: list[Cluster] = field(default_factory=list)
    discard: list[Cluster] = field(default_factory=list)
    duplicates: list[Cluster] = field(default_factory=list)


def partition(clusters: list[Cluster], config: Config) -> PolicyResult:
    publish_at = int(config.publishing.get("publish_threshold", 7))
    discard_below = int(config.publishing.get("discard_threshold", 4))
    result = PolicyResult()
    for cluster in clusters:
        if cluster.is_duplicate and not cluster.is_update:
            result.duplicates.append(cluster)
        elif cluster.impact >= publish_at:
            result.breaking.append(cluster)
        elif cluster.impact < discard_below:
            result.discard.append(cluster)
        else:
            result.midtier.append(cluster)
    return result


def _local(now: datetime, config: Config) -> datetime:
    return now.astimezone(ZoneInfo(config.timezone))


def should_post_roundup(conn: sqlite3.Connection, now: datetime, config: Config) -> bool:
    local = _local(now, config)
    if local.hour < int(config.publishing.get("roundup_hour", 16)):
        return False
    return store.kv_get(conn, ROUNDUP_KV_KEY) != local.date().isoformat()


def mark_roundup_posted(conn: sqlite3.Connection, now: datetime, config: Config) -> None:
    store.kv_set(conn, ROUNDUP_KV_KEY, _local(now, config).date().isoformat())
