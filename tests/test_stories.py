"""Story fingerprinting and cross-run memory."""
import json
from datetime import datetime, timedelta, timezone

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


def test_label_tokens_splits_glued_vendor_names():
    """The model writes the same vendor both glued and hyphenated across runs:
    the 2026-07-20 breach was stored as "hugging-face-..." and the 08-14
    re-coverage as "...-huggingface-...". Ungued, the two share no vendor
    tokens and a month-long story fragments into unmatchable aliases."""
    assert {"hugging", "face"} <= stories.label_tokens(
        "openai-huggingface-authorization-attack")
    assert stories.similarity(
        stories.label_tokens("huggingface-breach"),
        stories.label_tokens("hugging-face-breach"),
    ) > 0


def test_similarity_bounds():
    assert stories.similarity(set(), set()) == 0.0
    assert stories.similarity({"a"}, set()) == 0.0
    assert stories.similarity({"a", "b"}, {"a", "b"}) == 1.0
    assert stories.similarity({"a", "b"}, {"b", "c"}) == pytest.approx(1 / 3)


def _index(pairs):
    """Minimal stand-in for story_index rows (dicts index like sqlite3.Row)."""
    return [
        {"fingerprint": fp, "headline": fp, "cve_ids": json.dumps(cves),
         "last_updated": updated, "report_count": 1}
        for fp, cves, updated in pairs
    ]


def _row(fp, cves=(), updated="2026-07-21T19:24:00+00:00", headline=None,
         report_count=1):
    """One story_index row, with a headline distinct from the fingerprint."""
    return {"fingerprint": fp, "headline": headline if headline is not None else fp,
            "cve_ids": json.dumps(list(cves)), "last_updated": updated,
            "report_count": report_count}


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
    assert stories.match_published(repeat, [], index, stories.Thresholds()) == published


def test_match_published_ignores_unrelated_stories():
    index = _index([
        ("cisco-asa-webvpn-rce", [], "2026-07-21T19:24:00+00:00"),
        ("anubis-ransomware-coca-cola-fairlife-attack", [], "2026-07-22T19:24:00+00:00"),
    ])
    assert stories.match_published("okta-scim-token-leak", [], index, stories.Thresholds()) is None


def test_match_published_prefers_best_score():
    index = _index([
        ("adobe-chrome-extension-flaw", [], "2026-07-21T19:24:00+00:00"),
        ("adobe-chrome-extension-whatsapp-web-flaw", [], "2026-07-20T19:24:00+00:00"),
    ])
    got = stories.match_published(
        "adobe-acrobat-chrome-extension-whatsapp-web-flaw", [], index,
        stories.Thresholds(),
    )
    assert got == "adobe-chrome-extension-whatsapp-web-flaw"


def test_match_published_empty_index():
    assert stories.match_published("anything-at-all", [], [], stories.Thresholds()) is None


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


# --- tiered matching ------------------------------------------------------
# Regression cases taken verbatim from the 2026-08-03..10 production index,
# where a single 0.8 label threshold caught 2 of 11 real repeats.

def test_vocabulary_drift_is_caught_via_the_stored_headline():
    """Levi Strauss: labels share NO tokens (jaccard 0.00); only the real
    headlines connect them. Published 2026-08-07 and again 2026-08-10."""
    index = [_row("levis-corporate-data-breach",
                  headline="Levi Strauss & Co. says hackers stole corporate data in cyberattack")]
    assert stories.match_published(
        "levi-strauss-cyberattack", [], index, stories.Thresholds(),
        headline="Corporate Data Stolen in Levi Strauss Cyberattack",
    ) == "levis-corporate-data-breach"


NARRATIVE_REPEATS = [
    ("suisun-city-911-malware", "suisun-city-cyberattack"),
    ("us-water-system-cyberattacks", "us-water-systems-cyberattacks-2026"),
    ("natjack-nat-table-attacks", "natjack-nat-table-hijacking"),
    ("macos-clickfix-infostealer", "macos-clickfix-campaign"),
    ("chrome-151-security-update", "chrome-151-security-fixes"),
]


@pytest.mark.parametrize("published,repeat", NARRATIVE_REPEATS)
def test_narrative_repeats_below_the_old_threshold_are_caught(published, repeat):
    """No CVE ids on either side, so the label is the only signal and the bar
    drops to 0.5. Every one of these scored 0.40-0.60 and slipped through."""
    assert stories.match_published(
        repeat, [], [_row(published)], stories.Thresholds()) == published


DISTINCT_CVES = [
    ("tp-link-omada-weak-credential-storage", ["CVE-2026-70001"],
     "tp-link-omada-weak-credential-protection", ["CVE-2026-70002"]),
    ("openemr-8-2-0-stored-xss", ["CVE-2026-67612"],
     "cvat-stored-xss", ["CVE-2026-65986"]),
    ("angular-i18n-xss", ["CVE-2026-69151"], "angular-ssr-xss", ["CVE-2026-69149"]),
    ("utt-hiper-1250gw-stack-overflow", ["CVE-2026-18801"],
     "utt-hiper-1200gw-stack-overflow", ["CVE-2026-18802"]),
]


@pytest.mark.parametrize("pub,pub_cves,new,new_cves", DISTINCT_CVES)
def test_disjoint_cve_sets_are_never_duplicates(pub, pub_cves, new, new_cves):
    """Separate vulnerabilities in the same product share most label tokens
    (0.36-0.56). Suppressing these would lose real coverage, so disjoint CVE
    ids veto the match no matter how alike the labels read."""
    assert stories.match_published(
        new, new_cves, [_row(pub, pub_cves)], stories.Thresholds()) is None


def test_shared_cve_matches_despite_unlike_labels():
    """Three WordPress stories, one CVE, labels scoring 0.20-0.50."""
    index = [_row("wordpress-xss2shell", ["CVE-2026-64638"])]
    assert stories.match_published(
        "wordpress-login-reflected-xss", ["CVE-2026-64638"], index,
        stories.Thresholds()) == "wordpress-xss2shell"


def test_multi_cve_roundup_sharing_one_id_is_not_a_duplicate():
    """A 10-CVE vendor roundup overlapping a single-CVE story on one id is not
    re-coverage; proportion decides, not bare intersection."""
    roundup = _row("veeam-service-provider-console-vulns",
                   [f"CVE-2026-580{i}" for i in range(9)] + ["CVE-2026-64633"])
    assert stories.match_published(
        "veeam-one-13-1-vulnerabilities", ["CVE-2026-64633"], [roundup],
        stories.Thresholds()) is None


# --- update budget --------------------------------------------------------

FRESH = "2026-08-10T12:00:00+00:00"
NOW = datetime(2026, 8, 10, 13, 0, tzinfo=timezone.utc)


def test_update_refused_inside_the_cooldown():
    assert stories.update_allowed(_row("fp", updated=FRESH), NOW) is False


def test_update_allowed_once_past_the_cooldown():
    old = (NOW - timedelta(hours=169)).isoformat()
    assert stories.update_allowed(_row("fp", updated=old), NOW) is True


def test_update_refused_once_the_story_has_published_twice():
    old = (NOW - timedelta(hours=200)).isoformat()
    assert stories.update_allowed(
        _row("fp", updated=old, report_count=2), NOW) is False


def test_update_refused_when_the_story_is_no_longer_in_memory():
    assert stories.update_allowed(None, NOW) is False


# --- headline + alias recording -------------------------------------------

def test_record_published_stores_the_real_headline(tmp_path):
    from cybersauce.pipeline.enrich import Enrichment
    conn = store.connect(tmp_path)
    cluster = Cluster(label="acme-breach", impact=8, kind="breach", cve_ids=[],
                      keys=["k1"], rows=[])
    enrichment = Enrichment(headline="Acme discloses payroll breach", tldr="t",
                            bullets=[], best_coverage_url=None,
                            original_source_url=None)
    stories.record_published(conn, [cluster], {"acme-breach": enrichment})
    [row] = store.story_index(conn)
    assert row["headline"] == "Acme discloses payroll breach"
    conn.close()


def test_record_published_falls_back_to_the_row_title(tmp_path):
    conn = store.connect(tmp_path)
    row = {"key": "k", "title": "Acme discloses payroll breach",
           "link": "https://outlet.test/a", "summary": "", "raw_html": "",
           "source": "Outlet"}
    cluster = Cluster(label="acme-breach", impact=8, kind="breach", cve_ids=[],
                      keys=["k"], rows=[row])
    stories.record_published(conn, [cluster])
    [stored] = store.story_index(conn)
    assert stored["headline"] == "Acme discloses payroll breach"
    conn.close()


def test_re_coverage_records_under_the_matched_fingerprint(tmp_path):
    """A drifted label must not mint a second story row: that alias would
    dilute the index and make the next repeat even harder to match."""
    conn = store.connect(tmp_path)
    first = Cluster(label="suisun-city-911-malware", impact=6, kind="breach",
                    cve_ids=[], keys=["k1"], rows=[])
    stories.record_published(conn, [first])
    second = Cluster(label="suisun-city-cyberattack", impact=5, kind="breach",
                     cve_ids=[], keys=["k2"], rows=[])
    stories.record_published(
        conn, [second], matched={"suisun-city-cyberattack": "suisun-city-911-malware"})
    rows = store.story_index(conn)
    assert [r["fingerprint"] for r in rows] == ["suisun-city-911-malware"]
    assert rows[0]["report_count"] == 2
    conn.close()


def test_placeholder_titles_never_become_a_story_headline(tmp_path):
    """Every Mastodon item arrives titled "No Title"; storing that would match
    it against every other untitled story."""
    conn = store.connect(tmp_path)
    row = {"key": "k", "title": "No Title", "link": "https://m.test/1",
           "summary": "", "raw_html": "", "source": "@x@mastodon.social"}
    cluster = Cluster(label="acme-breach", impact=8, kind="breach", cve_ids=[],
                      keys=["k"], rows=[row])
    stories.record_published(conn, [cluster])
    [stored] = store.story_index(conn)
    assert stored["headline"] == "acme-breach"
    conn.close()
