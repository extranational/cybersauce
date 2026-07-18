"""Publication policy: the impact gate (spec §3). Breaking clusters post as
full story blocks, mid-tier as one-liners — every run; sub-floor clusters are
never published."""
from __future__ import annotations

from dataclasses import dataclass, field

from cybersauce.models import Config
from cybersauce.pipeline.triage import Cluster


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
