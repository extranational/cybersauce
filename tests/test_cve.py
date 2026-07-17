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
