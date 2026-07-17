"""KEV catalog fetcher: baseline on first run, diff afterwards."""
import json

import httpx
import pytest

from cybersauce.fetchers import FETCHERS
from cybersauce.models import Config, Source

CATALOG = {
    "catalogVersion": "2026.07.17",
    "vulnerabilities": [
        {"cveID": "CVE-2026-1111", "vendorProject": "Ivanti", "product": "EPMM",
         "vulnerabilityName": "Auth bypass", "shortDescription": "Bad auth.",
         "requiredAction": "Apply updates.", "dueDate": "2026-08-07"},
        {"cveID": "CVE-2026-2222", "vendorProject": "Cisco", "product": "SD-WAN",
         "vulnerabilityName": "RCE", "shortDescription": "Remote code execution.",
         "requiredAction": "Apply updates.", "dueDate": "2026-08-07"},
    ],
}


def _client(payload):
    def handler(request):
        return httpx.Response(200, json=payload)
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _config(tmp_path):
    return Config(root=tmp_path, slack_channel="C", model="m", base_url="u",
                  lookback_hours=6, timezone="UTC", nitter_enabled=False, nitter_instances=[])


def _source():
    return Source(name="CISA KEV", type="kev",
                  url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")


@pytest.mark.asyncio
async def test_first_run_baselines_and_emits_nothing(tmp_path):
    async with _client(CATALOG) as client:
        items = await FETCHERS["kev"](_source(), _config(tmp_path), client)
    assert items == []
    cursor = json.loads((tmp_path / "state" / "scratch" / "kev.json").read_text())
    assert set(cursor["cve_ids"]) == {"CVE-2026-1111", "CVE-2026-2222"}


@pytest.mark.asyncio
async def test_second_run_emits_only_new(tmp_path):
    async with _client(CATALOG) as client:
        await FETCHERS["kev"](_source(), _config(tmp_path), client)
    grown = {**CATALOG, "vulnerabilities": CATALOG["vulnerabilities"] + [
        {"cveID": "CVE-2026-3333", "vendorProject": "FooCorp", "product": "Widget",
         "vulnerabilityName": "SQLi", "shortDescription": "Injection.",
         "requiredAction": "Apply updates.", "dueDate": "2026-08-14"}]}
    async with _client(grown) as client:
        items = await FETCHERS["kev"](_source(), _config(tmp_path), client)
    [item] = items
    assert item.title == "KEV: CVE-2026-3333 — FooCorp Widget — SQLi"
    assert item.link == "https://nvd.nist.gov/vuln/detail/CVE-2026-3333"
    assert "Required action: Apply updates." in item.summary
    assert "Due: 2026-08-14" in item.summary
