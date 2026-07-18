"""Publish gate, discard floor, duplicate suppression."""
from pathlib import Path

from cybersauce.models import Config
from cybersauce.pipeline import policy
from cybersauce.pipeline.triage import Cluster


def _config(tmp_path=Path("."), **publishing):
    block = {"publish_threshold": 7, "discard_threshold": 4, **publishing}
    return Config(root=tmp_path, slack_channel="C", model="m", base_url="u",
                  lookback_hours=6, timezone="America/Los_Angeles",
                  nitter_enabled=False, nitter_instances=[], publishing=block)


def _c(label, impact, **kw):
    return Cluster(label=label, impact=impact, kind="breach", cve_ids=[],
                   keys=[], rows=[], **kw)


def test_partition_thresholds():
    result = policy.partition([_c("hot", 9), _c("mid", 5), _c("cold", 2)], _config())
    assert [c.label for c in result.breaking] == ["hot"]
    assert [c.label for c in result.midtier] == ["mid"]
    assert [c.label for c in result.discard] == ["cold"]


def test_partition_duplicates_suppressed_unless_update():
    dup = _c("rerun", 9, is_duplicate=True)
    update = _c("rerun-update", 9, is_duplicate=True, is_update=True)
    result = policy.partition([dup, update], _config())
    assert [c.label for c in result.duplicates] == ["rerun"]
    assert [c.label for c in result.breaking] == ["rerun-update"]
