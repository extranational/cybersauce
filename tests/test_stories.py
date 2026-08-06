"""Story fingerprinting and cross-run memory."""
import json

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


# --- token matching -------------------------------------------------------

def test_label_tokens_drops_cve_and_numeric_tokens():
    # a bare label and the same label with its CVE appended must normalize alike
    assert stories.label_tokens("checkpoint-smartconsole-auth-bypass") == (
        stories.label_tokens("checkpoint-smartconsole-auth-bypass-cve-2026-16232")
    )


def test_label_tokens_is_order_independent():
    a = stories.label_tokens("anubis-ransomware-coca-cola-fairlife-attack")
    b = stories.label_tokens("anubis-coca-cola-fairlife-ransomware-attack")
    assert a == b


def test_similarity_bounds():
    assert stories.similarity(set(), set()) == 0.0
    assert stories.similarity({"a"}, set()) == 0.0
    assert stories.similarity({"a", "b"}, {"a", "b"}) == 1.0
    assert stories.similarity({"a", "b"}, {"b", "c"}) == pytest.approx(1 / 3)


def _index(pairs):
    """Minimal stand-in for story_index rows (dicts index like sqlite3.Row)."""
    return [
        {"fingerprint": fp, "headline": fp, "cve_ids": json.dumps(cves),
         "last_updated": updated}
        for fp, cves, updated in pairs
    ]


# fingerprint pairs observed repeating across runs in production
REAL_REPEATS = [
    ("anubis-ransomware-coca-cola-fairlife-attack",
     "anubis-coca-cola-fairlife-ransomware-attack"),
    ("checkpoint-smartconsole-auth-bypass+CVE-2026-16232",
     "checkpoint-smartconsole-auth-bypass-cve-2026-16232+CVE-2026-16232"),
    ("adobe-chrome-extension-whatsapp-web-flaw",
     "adobe-acrobat-chrome-extension-whatsapp-web-flaw"),
    ("hermes-ai-agent-thai-finance-ministry",
     "hermes-ai-agent-thai-finance-ministry-attack"),
    ("chatgpt-agentforger-phishing-rce",
     "chatgpt-agentforger-vulnerability-phishing-rce"),
    ("anthropic-claude-cowork-sandbox-escape",
     "anthropic-claude-cowork-sandbox-escape+CVE-2026-46331"),
]


@pytest.mark.parametrize("published,repeat", REAL_REPEATS)
def test_match_published_catches_real_repeats(published, repeat):
    index = _index([(published, [], "2026-07-21T19:24:00+00:00")])
    assert stories.match_published(repeat, [], index, 0.8) == published


def test_match_published_ignores_unrelated_stories():
    index = _index([
        ("cisco-asa-webvpn-rce", [], "2026-07-21T19:24:00+00:00"),
        ("anubis-ransomware-coca-cola-fairlife-attack", [], "2026-07-22T19:24:00+00:00"),
    ])
    assert stories.match_published("okta-scim-token-leak", [], index, 0.8) is None


def test_match_published_prefers_best_score():
    index = _index([
        ("adobe-chrome-extension-flaw", [], "2026-07-21T19:24:00+00:00"),
        ("adobe-chrome-extension-whatsapp-web-flaw", [], "2026-07-20T19:24:00+00:00"),
    ])
    got = stories.match_published(
        "adobe-acrobat-chrome-extension-whatsapp-web-flaw", [], index, 0.8
    )
    assert got == "adobe-chrome-extension-whatsapp-web-flaw"


def test_match_published_empty_index():
    assert stories.match_published("anything-at-all", [], [], 0.8) is None


def test_candidates_for_filters_and_caps():
    index = _index([
        ("ivanti-epmm-zero-days", ["CVE-2026-4427"], "2026-07-24T00:00:00+00:00"),
        ("ivanti-epmm-followup", [], "2026-07-23T00:00:00+00:00"),
        ("totally-unrelated-breach", [], "2026-07-22T00:00:00+00:00"),
    ])
    got = stories.candidates_for([{"ivanti", "epmm"}], index, limit=10)
    assert [r["fingerprint"] for r in got] == [
        "ivanti-epmm-zero-days", "ivanti-epmm-followup"
    ]
    assert len(stories.candidates_for([{"ivanti", "epmm"}], index, limit=1)) == 1


def test_candidates_for_matches_on_cve_id():
    index = _index([
        ("some-vendor-advisory", ["CVE-2026-4427"], "2026-07-24T00:00:00+00:00"),
        ("unrelated-story", [], "2026-07-23T00:00:00+00:00"),
    ])
    got = stories.candidates_for([{"CVE-2026-4427"}], index, limit=10)
    assert [r["fingerprint"] for r in got] == ["some-vendor-advisory"]


def test_record_published_records_links(tmp_path):
    from cybersauce.pipeline.enrich import Enrichment
    conn = store.connect(tmp_path)
    cluster = Cluster(label="ivanti-epmm", impact=9, kind="cve", cve_ids=[],
                      keys=[], rows=[])
    enrichment = Enrichment(headline="h", tldr="t", bullets=[],
                            best_coverage_url="https://outlet.test/story",
                            original_source_url="https://vendor.test/adv")
    stories.record_published(conn, [cluster], {"ivanti-epmm": enrichment})
    assert store.published_urls(conn) == {
        "https://outlet.test/story", "https://vendor.test/adv"}
    assert store.story_has_source(conn, stories.fingerprint("ivanti-epmm", [])) is True
    conn.close()


def test_record_published_without_enrichment_records_row_links(tmp_path):
    conn = store.connect(tmp_path)
    row = {"key": "k", "title": "t", "link": "https://outlet.test/a",
           "summary": "", "raw_html": "", "source": "Outlet"}
    cluster = Cluster(label="story", impact=9, kind="breach", cve_ids=[],
                      keys=["k"], rows=[row])
    stories.record_published(conn, [cluster])
    assert store.published_urls(conn) == {"https://outlet.test/a"}
    assert store.story_has_source(conn, stories.fingerprint("story", [])) is False
    conn.close()


def test_record_published_persists_sightings_under_the_story_fingerprint(conn):
    from cybersauce.pipeline.enrich import Enrichment, Sighting
    from cybersauce.pipeline.triage import Cluster

    cluster = Cluster(label="acme-breach", impact=8, kind="breach",
                      cve_ids=["CVE-2026-1"], keys=["k1"],
                      rows=[{"link": "https://feed.test/x"}])
    enrichment = Enrichment(
        headline="H", tldr="T", bullets=[],
        best_coverage_url=None, original_source_url=None,
        sightings=[Sighting(url="https://outlet.test/a", origin="result")])

    stories.record_published(conn, [cluster], {"acme-breach": enrichment})

    row = conn.execute("SELECT fingerprint, domain FROM discovery_sightings").fetchone()
    assert row["fingerprint"] == stories.fingerprint("acme-breach", ["CVE-2026-1"])
    assert row["domain"] == "outlet.test"


def test_record_published_without_enrichment_records_no_sightings(conn):
    from cybersauce.pipeline.triage import Cluster

    cluster = Cluster(label="quiet-story", impact=5, kind="other", cve_ids=[],
                      keys=["k1"], rows=[{"link": "https://feed.test/x"}])
    stories.record_published(conn, [cluster], {})
    assert conn.execute("SELECT COUNT(*) FROM discovery_sightings").fetchone()[0] == 0
