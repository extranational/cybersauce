"""Publish gate, discard floor, duplicate suppression, roundup trigger."""
from datetime import datetime, timezone
from pathlib import Path

from cybersauce import store
from cybersauce.models import Config
from cybersauce.pipeline import policy
from cybersauce.pipeline.triage import Cluster


def _config(tmp_path=Path("."), **publishing):
    block = {"publish_threshold": 7, "discard_threshold": 4, "roundup_hour": 16, **publishing}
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


def test_should_post_roundup_gate(tmp_path):
    conn = store.connect(tmp_path)
    config = _config(tmp_path)
    # 2026-07-17 10:00 PT = 17:00 UTC -> before roundup_hour 16? No: 10am local < 16
    before = datetime(2026, 7, 17, 17, 0, tzinfo=timezone.utc)
    after = datetime(2026, 7, 18, 0, 30, tzinfo=timezone.utc)   # 17:30 PT on Jul 17
    assert policy.should_post_roundup(conn, before, config) is False
    assert policy.should_post_roundup(conn, after, config) is True
    policy.mark_roundup_posted(conn, after, config)
    assert policy.should_post_roundup(conn, after, config) is False   # once per day
    next_day = datetime(2026, 7, 19, 0, 30, tzinfo=timezone.utc)      # 17:30 PT Jul 18
    assert policy.should_post_roundup(conn, next_day, config) is True
    conn.close()
