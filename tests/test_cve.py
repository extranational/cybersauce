"""NVD CVSS lookup with SQLite cache and per-run cap."""
import httpx
import pytest

from cybersauce import store
from cybersauce.pipeline import cve

NVD_BODY = {
    "vulnerabilities": [{
        "cve": {
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"criteria": "cpe:2.3:a:ivanti:epmm:12.0:*:*:*:*:*:*:*"}]}]}],
        }
    }]
}


def _config(tmp_path, **enrichment):
    from cybersauce.models import Config
    block = {"enabled": True, "nvd_enabled": True, "nvd_max_per_run": 10, **enrichment}
    return Config(root=tmp_path, slack_channel="C", model="m", base_url="u",
                  lookback_hours=6, timezone="UTC", nitter_enabled=False,
                  nitter_instances=[], enrichment=block)


def test_lookup_fetches_and_caches(tmp_path):
    conn = store.connect(tmp_path)
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, json=NVD_BODY)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    info = cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path), client)
    assert info["CVE-2026-1111"].cvss == 9.8
    assert info["CVE-2026-1111"].vendor == "Ivanti"
    # second call served from cache — no new HTTP
    cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path), client)
    assert len(calls) == 1
    conn.close()


def test_lookup_respects_cap_and_failures(tmp_path):
    conn = store.connect(tmp_path)
    def handler(request):
        return httpx.Response(500)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    info = cve.lookup(conn, ["CVE-2026-1111", "CVE-2026-2222"],
                      _config(tmp_path, nvd_max_per_run=1), client)
    # failure -> no entry, no crash; cap -> second id never attempted
    assert info == {}
    conn.close()


def test_lookup_disabled_skips_http(tmp_path):
    conn = store.connect(tmp_path)
    def handler(request):
        raise AssertionError("must not call NVD when disabled")
    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path, nvd_enabled=False), client) == {}
    conn.close()


def test_roundup_normal_volume():
    entries = [
        cve.CveInfo("CVE-2026-1111", 9.8, "Ivanti", "EPMM", kev=True,
                    link="https://n.test/1", title="Auth bypass"),
        cve.CveInfo("CVE-2026-2222", None, "", "", link=""),
    ]
    text = cve.build_roundup(entries)
    lines = text.split("\n")
    assert lines[0] == "<https://n.test/1|CVE-2026-1111> — Ivanti EPMM — CVSS 9.8 — Auth bypass [KEV]"
    assert lines[1] == "`CVE-2026-2222` — CVSS —"


def test_roundup_high_volume_rolls_up_by_vendor():
    entries = [cve.CveInfo(f"CVE-2026-{i:04d}", 5.0 + i / 10, "Ivanti", "EPMM") for i in range(16)]
    entries[0].kev = True
    text = cve.build_roundup(entries, rollup_threshold=15)
    assert text == "*Ivanti*: 16 CVEs (worst 6.5, 1 in KEV)"


def test_roundup_sanitizes_untrusted_text_and_links():
    entries = [
        cve.CveInfo("CVE-2026-3333", 5.0, "Evil & Co", "Pwn <!channel>",
                    link="javascript:alert(1)",
                    title="Bad <https://evil.test|x> title"),
    ]
    text = cve.build_roundup(entries)
    assert "javascript:" not in text
    assert "`CVE-2026-3333`" in text
    assert "Evil &amp; Co Pwn &lt;!channel&gt;" in text
    assert "Bad &lt;https://evil.test|x&gt; title" in text


def test_entries_from_items_kev_title_parsing():
    from cybersauce.pipeline.triage import TriageResult
    row = {"key": "k1", "title": "KEV: CVE-2026-1111 — Ivanti EPMM — Auth bypass",
           "link": "https://nvd.nist.gov/vuln/detail/CVE-2026-1111"}
    results = {"k1": TriageResult(impact=8, cve_ids=["CVE-2026-1111"], cluster="x", kind="cve")}
    [entry] = cve.entries_from_items([row], results, {})
    assert entry.kev is True
    assert entry.vendor == "Ivanti" and entry.product == "EPMM"
    assert entry.link == "https://nvd.nist.gov/vuln/detail/CVE-2026-1111"
    assert entry.title == "Auth bypass"


def test_entries_from_items_strips_cve_id_from_title():
    from cybersauce.pipeline.triage import TriageResult
    row = {"key": "k1",
           "title": "CVE-2026-53410: Zoom Clients for Windows TOCTOU Race Condition",
           "link": "https://cve.threatint.com/CVE/CVE-2026-53410"}
    results = {"k1": TriageResult(impact=5, cve_ids=["CVE-2026-53410"], cluster="x", kind="cve")}
    [entry] = cve.entries_from_items([row], results, {})
    assert entry.title == "Zoom Clients for Windows TOCTOU Race Condition"


NVD_BODY_V40 = {
    "vulnerabilities": [{
        "cve": {
            "metrics": {"cvssMetricV40": [{"cvssData": {"baseScore": 8.7}}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"criteria": "cpe:2.3:a:acme:widget_pro:1.0:*:*:*:*:*:*:*"}]}]}],
        }
    }]
}


def test_parse_reads_cvss_v40():
    """CNAs publish 4.0 for new CVEs; V3.x is often absent entirely."""
    info = cve._parse_nvd("CVE-2026-10050", NVD_BODY_V40)
    assert info.cvss == 8.7
    assert info.vendor == "Acme"
    assert info.product == "Widget Pro"


def test_parse_prefers_v40_when_several_versions_present():
    body = {"vulnerabilities": [{"cve": {"metrics": {
        "cvssMetricV31": [{"cvssData": {"baseScore": 5.0}}],
        "cvssMetricV40": [{"cvssData": {"baseScore": 9.1}}],
    }}}]}
    assert cve._parse_nvd("CVE-2026-0001", body).cvss == 9.1


def test_parse_falls_back_through_v31_v30_v2():
    for key, score in (("cvssMetricV31", 7.2), ("cvssMetricV30", 6.1),
                       ("cvssMetricV2", 4.3)):
        body = {"vulnerabilities": [{"cve": {"metrics": {
            key: [{"cvssData": {"baseScore": score}}]}}}]}
        assert cve._parse_nvd("CVE-2026-0001", body).cvss == score


def test_parse_no_metrics_yields_none():
    body = {"vulnerabilities": [{"cve": {"metrics": {}}}]}
    assert cve._parse_nvd("CVE-2026-0001", body).cvss is None


def test_stale_null_cache_entry_is_refetched(tmp_path):
    """A CVE scored by NVD after we first saw it must be picked up."""
    from datetime import datetime, timedelta, timezone
    conn = store.connect(tmp_path)
    store.cve_cache_put(conn, "CVE-2026-1111", None, "", "")
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, json=NVD_BODY)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    later = datetime.now(timezone.utc) + timedelta(hours=25)
    info = cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path), client, now=later)
    assert len(calls) == 1
    assert info["CVE-2026-1111"].cvss == 9.8
    conn.close()


def test_fresh_null_cache_entry_is_not_refetched(tmp_path):
    from datetime import datetime, timedelta, timezone
    conn = store.connect(tmp_path)
    store.cve_cache_put(conn, "CVE-2026-1111", None, "", "")

    def handler(request):
        raise AssertionError("must not re-fetch inside the retry window")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    soon = datetime.now(timezone.utc) + timedelta(hours=1)
    info = cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path), client, now=soon)
    assert info["CVE-2026-1111"].cvss is None
    conn.close()


def test_scored_cache_entry_is_never_refetched(tmp_path):
    """Base scores do not meaningfully change; only misses expire."""
    from datetime import datetime, timedelta, timezone
    conn = store.connect(tmp_path)
    store.cve_cache_put(conn, "CVE-2026-1111", 7.5, "Ivanti", "EPMM")

    def handler(request):
        raise AssertionError("must not re-fetch a cached score")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    much_later = datetime.now(timezone.utc) + timedelta(days=90)
    info = cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path), client,
                      now=much_later)
    assert info["CVE-2026-1111"].cvss == 7.5
    conn.close()
