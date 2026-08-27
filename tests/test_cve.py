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


def test_roundup_lists_every_cve_even_at_high_volume():
    # No rollup: a large batch is listed in full, sorted by CVSS descending,
    # so the worst CVEs are never hidden behind a "N CVEs (worst X)" summary.
    entries = [cve.CveInfo(f"CVE-2026-{i:04d}", 5.0 + i / 10, "Ivanti", "EPMM") for i in range(16)]
    entries[0].kev = True  # CVE-2026-0000, the lowest-scored (5.0), is in KEV
    lines = cve.build_roundup(entries).split("\n")
    assert len(lines) == 16                                  # every CVE listed
    assert lines[0] == "`CVE-2026-0015` — Ivanti EPMM — CVSS 6.5"   # highest first
    assert lines[-1] == "`CVE-2026-0000` — Ivanti EPMM — CVSS 5.0 [KEV]"  # lowest last, KEV kept


def test_top_headline_prefers_highest_cvss_entry_title():
    entries = [
        cve.CveInfo("CVE-2026-1111", 7.5, "Ivanti", "EPMM", title="Auth bypass"),
        cve.CveInfo("CVE-2026-2222", 9.8, "Acme", "VPN", title="Unauth RCE"),
    ]
    assert cve.top_headline(entries) == "Unauth RCE"


def test_top_headline_falls_back_to_vendor_product_then_id():
    assert cve.top_headline(
        [cve.CveInfo("CVE-2026-3333", 8.0, "Acme", "VPN", title="")]) == "Acme VPN"
    assert cve.top_headline(
        [cve.CveInfo("CVE-2026-4444", 8.0, "", "", title="")]) == "CVE-2026-4444"


def test_top_headline_ranks_unscored_below_scored():
    entries = [
        cve.CveInfo("CVE-2026-5555", None, "", "", title="Unscored"),
        cve.CveInfo("CVE-2026-6666", 6.0, "", "", title="Scored"),
    ]
    assert cve.top_headline(entries) == "Scored"


def test_top_headline_none_for_no_entries():
    assert cve.top_headline([]) is None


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


def test_api_key_is_sent_as_header(tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "secret-key")
    conn = store.connect(tmp_path)
    seen = {}

    def handler(request):
        seen["apiKey"] = request.headers.get("apiKey")
        return httpx.Response(200, json=NVD_BODY)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path), client,
               sleep=lambda _: None)
    assert seen["apiKey"] == "secret-key"
    conn.close()


def test_no_key_sends_no_header_and_paces_for_keyless_limit(tmp_path, monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    conn = store.connect(tmp_path)
    seen, slept = [], []

    def handler(request):
        seen.append(request.headers.get("apiKey"))
        return httpx.Response(200, json=NVD_BODY)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cve.lookup(conn, ["CVE-2026-1111", "CVE-2026-2222"], _config(tmp_path),
               client, sleep=slept.append)
    assert seen == [None, None]
    assert slept == [cve.KEYLESS_INTERVAL]   # paced between, not before, requests
    conn.close()


def test_keyed_pacing_is_faster(tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "secret-key")
    conn = store.connect(tmp_path)
    slept = []

    def handler(request):
        return httpx.Response(200, json=NVD_BODY)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cve.lookup(conn, ["CVE-2026-1111", "CVE-2026-2222"], _config(tmp_path),
               client, sleep=slept.append)
    assert slept == [cve.KEYED_INTERVAL]
    conn.close()


def test_429_backs_off_and_retries_instead_of_silently_skipping(tmp_path, monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    conn = store.connect(tmp_path)
    slept, codes = [], [429, 200]

    def handler(request):
        code = codes.pop(0)
        return httpx.Response(code, json=NVD_BODY if code == 200 else {})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    info = cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path), client,
                      sleep=slept.append)
    assert info["CVE-2026-1111"].cvss == 9.8      # retry succeeded
    assert cve.BACKOFF_SECONDS in slept
    assert codes == []                             # both responses consumed
    conn.close()


def test_deadline_stops_new_requests_but_keeps_results_fetched_so_far(tmp_path, monkeypatch):
    """A sustained-429 run could otherwise sleep long enough to outlive the
    report run lock's TTL. Once nvd_deadline_seconds has elapsed, lookup()
    must stop issuing new HTTP requests -- but ids already fetched before the
    deadline stay in the returned map."""

    conn = store.connect(tmp_path)
    calls = []

    # A stateful fake clock rather than a fixed sequence of monotonic()
    # values: a fixed itertools.chain is consumed by *every* call to
    # time.monotonic(), so any incidental call elsewhere in lookup() would
    # silently eat a value meant for the deadline check and shift the whole
    # test for an unrelated reason. This fake only moves when explicitly
    # advanced (from the mock HTTP handler, once the first request
    # "completes"), so it tolerates any number of extra monotonic() calls
    # before or after that point without changing the outcome, and it never
    # raises StopIteration no matter how many times it's read.
    class FakeClock:
        def __init__(self):
            self.value = 0.0

        def advance(self, by):
            self.value += by

        def __call__(self):
            return self.value

    clock = FakeClock()
    monkeypatch.setattr(cve.time, "monotonic", clock)

    def handler(request):
        calls.append(str(request.url))
        # Simulate the first request itself taking long enough to blow the
        # deadline for every id after it.
        clock.advance(1000.0)
        return httpx.Response(200, json=NVD_BODY)

    client = httpx.Client(transport=httpx.MockTransport(handler))

    info = cve.lookup(
        conn,
        ["CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333"],
        _config(tmp_path, nvd_deadline_seconds=300, nvd_max_per_run=10),
        client,
        sleep=lambda _: None,
    )
    assert len(calls) == 1                       # only the first id fetched
    assert info["CVE-2026-1111"].cvss == 9.8      # already-fetched result kept
    assert "CVE-2026-2222" not in info
    assert "CVE-2026-3333" not in info
    conn.close()


def test_429_twice_gives_up_without_raising(tmp_path, monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    conn = store.connect(tmp_path)

    def handler(request):
        return httpx.Response(429, json={})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    assert cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path), client,
                      sleep=lambda _: None) == {}
    conn.close()


def _cve_row(key, title="CVE-2026-0001: something", link="https://x.test/1"):
    return {"key": key, "title": title, "link": link}


def _results(key, ids, impact=5):
    from cybersauce.pipeline.triage import TriageResult
    return {key: TriageResult(impact=impact, cve_ids=ids, cluster="c", kind="cve")}


def test_floor_publishes_at_or_above_and_drops_below():
    rows = [_cve_row("k1"), _cve_row("k2")]
    results = {**_results("k1", ["CVE-2026-0001"]), **_results("k2", ["CVE-2026-0002"])}
    cvss_map = {"CVE-2026-0001": cve.CveInfo("CVE-2026-0001", 6.0, "", ""),
                "CVE-2026-0002": cve.CveInfo("CVE-2026-0002", 5.9, "", "")}
    v = cve.apply_floor(rows, results, cvss_map, 6.0)
    assert v.publish_keys == ["k1"]          # exactly at the floor publishes
    assert v.below_floor_keys == ["k2"]
    assert v.hold_keys == []
    assert v.allowed_ids == {"CVE-2026-0001"}


def test_floor_holds_unscored_rows():
    rows = [_cve_row("k1")]
    results = _results("k1", ["CVE-2026-0001"])
    v = cve.apply_floor(rows, results, {}, 6.0)
    assert v.hold_keys == ["k1"]
    assert v.publish_keys == [] and v.below_floor_keys == []


def test_kev_row_bypasses_the_floor():
    rows = [_cve_row("k1", title="KEV: CVE-2026-0001 — Ivanti EPMM — Auth bypass")]
    results = _results("k1", ["CVE-2026-0001"])
    cvss_map = {"CVE-2026-0001": cve.CveInfo("CVE-2026-0001", 2.1, "", "")}
    v = cve.apply_floor(rows, results, cvss_map, 6.0)
    assert v.publish_keys == ["k1"]
    assert v.allowed_ids == {"CVE-2026-0001"}


def test_kev_row_bypasses_the_floor_even_when_unscored():
    rows = [_cve_row("k1", title="KEV: CVE-2026-0001 — Ivanti EPMM — Auth bypass")]
    v = cve.apply_floor(rows, _results("k1", ["CVE-2026-0001"]), {}, 6.0)
    assert v.publish_keys == ["k1"]


def test_multi_id_clearing_id_beats_unscored_sibling():
    """A row known to carry qualifying severity is never delayed."""
    rows = [_cve_row("k1")]
    results = _results("k1", ["CVE-2026-0001", "CVE-2026-0002"])
    cvss_map = {"CVE-2026-0001": cve.CveInfo("CVE-2026-0001", 9.1, "", "")}
    v = cve.apply_floor(rows, results, cvss_map, 6.0)
    assert v.publish_keys == ["k1"]
    assert v.allowed_ids == {"CVE-2026-0001"}     # unscored sibling not rendered


def test_multi_id_unscored_beats_all_fail():
    rows = [_cve_row("k1")]
    results = _results("k1", ["CVE-2026-0001", "CVE-2026-0002"])
    cvss_map = {"CVE-2026-0001": cve.CveInfo("CVE-2026-0001", 3.0, "", "")}
    v = cve.apply_floor(rows, results, cvss_map, 6.0)
    assert v.hold_keys == ["k1"]


def test_multi_id_all_scored_and_all_failing_is_below_floor():
    rows = [_cve_row("k1")]
    results = _results("k1", ["CVE-2026-0001", "CVE-2026-0002"])
    cvss_map = {"CVE-2026-0001": cve.CveInfo("CVE-2026-0001", 3.0, "", ""),
                "CVE-2026-0002": cve.CveInfo("CVE-2026-0002", 4.0, "", "")}
    v = cve.apply_floor(rows, results, cvss_map, 6.0)
    assert v.below_floor_keys == ["k1"]


def test_row_with_no_cve_ids_is_below_floor_not_held():
    """It renders nothing either way; below_floor keeps it out of the 48h
    pending backlog instead of churning until it expires."""
    rows = [_cve_row("k1")]
    v = cve.apply_floor(rows, _results("k1", []), {}, 6.0)
    assert v.below_floor_keys == ["k1"]
    assert v.hold_keys == []


def test_floor_none_publishes_everything():
    """nvd_enabled: false must reproduce pre-floor behaviour."""
    rows = [_cve_row("k1"), _cve_row("k2")]
    results = {**_results("k1", ["CVE-2026-0001"]), **_results("k2", ["CVE-2026-0002"])}
    cvss_map = {"CVE-2026-0001": cve.CveInfo("CVE-2026-0001", 1.0, "", "")}
    v = cve.apply_floor(rows, results, cvss_map, None)
    assert v.publish_keys == ["k1", "k2"]
    assert v.hold_keys == [] and v.below_floor_keys == []
    assert v.allowed_ids == {"CVE-2026-0001", "CVE-2026-0002"}


# --- CVE.org (cveawg) affected-product fallback -----------------------------

NVD_BODY_NO_CPE = {
    "vulnerabilities": [{
        "cve": {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0}}]}}
    }]
}

CVEORG_BODY = {
    "containers": {"cna": {
        "providerMetadata": {"shortName": "Ubiquiti"},
        "affected": [{"vendor": "Ubiquiti Inc", "product": "UniFi Talk Application"}],
    }}
}


def _split_handler(nvd_body, cveorg_body, calls):
    """Route the mock transport by host so a test can assert on each API."""
    def handler(request):
        calls.append(str(request.url))
        if request.url.host == "cveawg.mitre.org":
            if cveorg_body is None:
                return httpx.Response(404)
            return httpx.Response(200, json=cveorg_body)
        return httpx.Response(200, json=nvd_body)
    return handler


def test_cveorg_supplies_product_when_nvd_has_no_cpe(tmp_path):
    """NVD carries the CNA's score on disclosure day but no CPE data, so the
    roundup line rendered without any product. CVE.org has it immediately."""
    conn = store.connect(tmp_path)
    calls = []
    client = httpx.Client(transport=httpx.MockTransport(
        _split_handler(NVD_BODY_NO_CPE, CVEORG_BODY, calls)))
    info = cve.lookup(conn, ["CVE-2026-77554"], _config(tmp_path), client)
    assert info["CVE-2026-77554"].cvss == 10.0
    assert info["CVE-2026-77554"].vendor == "Ubiquiti Inc"
    assert info["CVE-2026-77554"].product == "UniFi Talk Application"
    assert any("cveawg.mitre.org" in c for c in calls)
    conn.close()


def test_cveorg_result_is_cached_with_the_score(tmp_path):
    conn = store.connect(tmp_path)
    calls = []
    client = httpx.Client(transport=httpx.MockTransport(
        _split_handler(NVD_BODY_NO_CPE, CVEORG_BODY, calls)))
    cve.lookup(conn, ["CVE-2026-77554"], _config(tmp_path), client)
    before = len(calls)
    info = cve.lookup(conn, ["CVE-2026-77554"], _config(tmp_path), client)
    assert len(calls) == before  # served from cache, no second round trip
    assert info["CVE-2026-77554"].product == "UniFi Talk Application"
    conn.close()


def test_cveorg_not_called_when_nvd_already_has_cpe(tmp_path):
    conn = store.connect(tmp_path)
    def handler(request):
        if request.url.host == "cveawg.mitre.org":
            raise AssertionError("must not call CVE.org when NVD has CPE data")
        return httpx.Response(200, json=NVD_BODY)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    info = cve.lookup(conn, ["CVE-2026-1111"], _config(tmp_path), client)
    assert info["CVE-2026-1111"].vendor == "Ivanti"
    conn.close()


def test_cveorg_disabled_skips_http(tmp_path):
    conn = store.connect(tmp_path)
    def handler(request):
        if request.url.host == "cveawg.mitre.org":
            raise AssertionError("must not call CVE.org when disabled")
        return httpx.Response(200, json=NVD_BODY_NO_CPE)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    info = cve.lookup(conn, ["CVE-2026-77554"],
                      _config(tmp_path, cveorg_enabled=False), client)
    assert info["CVE-2026-77554"].cvss == 10.0
    assert info["CVE-2026-77554"].product == ""
    conn.close()


def test_cveorg_failure_keeps_the_nvd_score(tmp_path):
    """CVE.org is best-effort; a failure must never cost us the score."""
    conn = store.connect(tmp_path)
    calls = []
    client = httpx.Client(transport=httpx.MockTransport(
        _split_handler(NVD_BODY_NO_CPE, None, calls)))
    info = cve.lookup(conn, ["CVE-2026-77554"], _config(tmp_path), client)
    assert info["CVE-2026-77554"].cvss == 10.0
    assert info["CVE-2026-77554"].product == ""
    conn.close()


def test_parse_cveorg_uses_first_affected_entry():
    body = {"containers": {"cna": {"affected": [
        {"vendor": "Ubiquiti Inc", "product": "UniFi OS Server"},
        {"vendor": "Ubiquiti Inc", "product": "Cloud Keys"},
    ]}}}
    assert cve._parse_cveorg(body) == ("Ubiquiti Inc", "UniFi OS Server")


def test_parse_cveorg_falls_back_to_cna_short_name_for_na_vendor():
    body = {"containers": {"cna": {
        "providerMetadata": {"shortName": "GitHub_M"},
        "affected": [{"vendor": "n/a", "product": "some-gem"}],
    }}}
    assert cve._parse_cveorg(body) == ("GitHub_M", "some-gem")


def test_parse_cveorg_uses_package_name_when_product_is_na():
    body = {"containers": {"cna": {
        "affected": [{"vendor": "Acme", "product": "n/a", "packageName": "acme-utils"}],
    }}}
    assert cve._parse_cveorg(body) == ("Acme", "acme-utils")


def test_parse_cveorg_drops_vendor_already_repeated_in_product():
    """CNA records often set product to the full 'Apache Tomcat'; rendering
    'Apache Apache Tomcat' looks broken."""
    body = {"containers": {"cna": {"affected": [
        {"vendor": "Apache", "product": "Apache Tomcat"}]}}}
    assert cve._parse_cveorg(body) == ("", "Apache Tomcat")


def test_parse_cveorg_preserves_vendor_casing():
    """NVD's CPE path title-cases; CVE.org strings are already correct and
    must not be mangled ('UniFi' -> 'Unifi')."""
    body = {"containers": {"cna": {"affected": [
        {"vendor": "Ubiquiti Inc", "product": "UniFi Access Application"}]}}}
    assert cve._parse_cveorg(body)[1] == "UniFi Access Application"


def test_parse_cveorg_no_affected_yields_empty():
    assert cve._parse_cveorg({"containers": {"cna": {}}}) == ("", "")


def test_scored_cache_entry_without_product_is_refetched(tmp_path):
    """A score cached before NVD/CVE.org knew the product must not pin an
    empty product forever — that is what emptied the roundup's product
    segment for every 2026 CVE."""
    from datetime import datetime, timedelta, timezone
    conn = store.connect(tmp_path)
    store.cve_cache_put(conn, "CVE-2026-77554", 10.0, "", "")
    calls = []
    client = httpx.Client(transport=httpx.MockTransport(
        _split_handler(NVD_BODY_NO_CPE, CVEORG_BODY, calls)))
    later = datetime.now(timezone.utc) + timedelta(hours=25)
    info = cve.lookup(conn, ["CVE-2026-77554"], _config(tmp_path), client, now=later)
    assert info["CVE-2026-77554"].product == "UniFi Talk Application"
    conn.close()


def test_scored_cache_entry_without_product_is_not_refetched_too_soon(tmp_path):
    from datetime import datetime, timedelta, timezone
    conn = store.connect(tmp_path)
    store.cve_cache_put(conn, "CVE-2026-77554", 10.0, "", "")
    def handler(request):
        raise AssertionError("must not re-fetch inside the retry window")
    client = httpx.Client(transport=httpx.MockTransport(handler))
    soon = datetime.now(timezone.utc) + timedelta(hours=1)
    info = cve.lookup(conn, ["CVE-2026-77554"], _config(tmp_path), client, now=soon)
    assert info["CVE-2026-77554"].cvss == 10.0
    conn.close()


def test_stale_cached_score_survives_a_failed_refetch(tmp_path):
    """Re-fetching a productless row must not cost us the score it already
    had. Without this, a run that blows its budget or deadline would drop
    the id from cvss_map, and apply_floor would hold a row that previously
    published straight from cache."""
    from datetime import datetime, timedelta, timezone
    conn = store.connect(tmp_path)
    store.cve_cache_put(conn, "CVE-2026-77554", 10.0, "", "")

    def handler(request):
        return httpx.Response(500)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    later = datetime.now(timezone.utc) + timedelta(hours=25)
    info = cve.lookup(conn, ["CVE-2026-77554"], _config(tmp_path), client, now=later)
    assert info["CVE-2026-77554"].cvss == 10.0
    conn.close()


def test_stale_cached_score_survives_an_exhausted_budget(tmp_path):
    from datetime import datetime, timedelta, timezone
    conn = store.connect(tmp_path)
    store.cve_cache_put(conn, "CVE-2026-77554", 10.0, "", "")

    def handler(request):
        raise AssertionError("budget is exhausted; no request expected")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    later = datetime.now(timezone.utc) + timedelta(hours=25)
    info = cve.lookup(conn, ["CVE-2026-77554"], _config(tmp_path, nvd_max_per_run=0),
                      client, now=later)
    assert info["CVE-2026-77554"].cvss == 10.0
    conn.close()
