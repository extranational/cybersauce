"""Story fingerprinting and cross-run memory."""
import pytest

from cybersauce import store
from cybersauce.pipeline import stories
from cybersauce.pipeline.triage import Cluster


def test_fingerprint_normalizes():
    fp = stories.fingerprint("Ivanti EPMM  Zero--Days!", ["CVE-2026-4428", "CVE-2026-4427"])
    assert fp == "ivanti-epmm-zero-days+CVE-2026-4427+CVE-2026-4428"


def test_fingerprint_no_cves():
    assert stories.fingerprint("big-breach", []) == "big-breach"


def test_record_published(tmp_path):
    conn = store.connect(tmp_path)
    cluster = Cluster(label="ivanti-epmm", impact=9, kind="exploit-activity",
                      cve_ids=["CVE-2026-4427"], keys=["k1"], rows=[])
    stories.record_published(conn, [cluster])
    [row] = store.story_index(conn)
    assert row["fingerprint"] == "ivanti-epmm+CVE-2026-4427"
    assert row["headline"] == "ivanti-epmm"
    conn.close()
