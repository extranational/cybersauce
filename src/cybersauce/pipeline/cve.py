"""CVE enrichment: NVD CVSS/vendor lookup (cached, capped) and the digest's
CVE roundup section (built deterministically in code, not by the LLM)."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

import httpx

from cybersauce import store
from cybersauce.models import Config

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class CveInfo:
    cve_id: str
    cvss: float | None
    vendor: str
    product: str
    kev: bool = False
    link: str = ""


def _parse_nvd(cve_id: str, body: dict) -> CveInfo:
    vulns = body.get("vulnerabilities") or []
    cve_obj = (vulns[0].get("cve") or {}) if vulns else {}
    metrics = cve_obj.get("metrics") or {}
    cvss = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            cvss = entries[0].get("cvssData", {}).get("baseScore")
            break
    vendor = product = ""
    for conf in cve_obj.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                parts = (match.get("criteria") or "").split(":")
                if len(parts) > 4:
                    vendor, product = parts[3].title(), parts[4].replace("_", " ").title()
                    break
            if vendor:
                break
        if vendor:
            break
    return CveInfo(cve_id=cve_id, cvss=cvss, vendor=vendor, product=product)


def lookup(
    conn: sqlite3.Connection,
    cve_ids: list[str],
    config: Config,
    client: httpx.Client,
) -> dict[str, CveInfo]:
    """Cache-first CVSS/vendor lookup; at most nvd_max_per_run API calls;
    failures are skipped (a missing score renders as '—')."""
    out: dict[str, CveInfo] = {}
    budget = int(config.enrichment.get("nvd_max_per_run", 10))
    enabled = bool(config.enrichment.get("nvd_enabled", True))
    for cve_id in dict.fromkeys(cve_ids):  # dedupe, keep order
        cached = store.cve_cache_get(conn, cve_id)
        if cached is not None:
            out[cve_id] = CveInfo(cve_id=cve_id, cvss=cached["cvss"],
                                  vendor=cached["vendor"], product=cached["product"])
            continue
        if not enabled or budget <= 0:
            continue
        budget -= 1
        try:
            resp = client.get(NVD_URL, params={"cveId": cve_id}, timeout=10)
            resp.raise_for_status()
            info = _parse_nvd(cve_id, resp.json())
        except Exception:
            continue  # NVD is best-effort; never blocks the digest
        store.cve_cache_put(conn, cve_id, info.cvss, info.vendor, info.product)
        out[cve_id] = info
    return out
