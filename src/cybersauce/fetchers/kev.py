"""CISA Known Exploited Vulnerabilities catalog fetcher.

Diffs the catalog against a cursor of seen CVE ids so every NEW KEV entry is
guaranteed to appear as an item with authoritative vendor/product/due-date
fields. First run only baselines (no flood of the whole historical catalog).
"""
from __future__ import annotations

import json

import httpx

from cybersauce import fetchers
from cybersauce.models import Config, Item, Source

CURSOR_FILE = "kev.json"


def _cursor_path(config: Config):
    return config.root / "state" / "scratch" / CURSOR_FILE


def _load_cursor(config: Config) -> set[str] | None:
    path = _cursor_path(config)
    if not path.exists():
        return None
    try:
        return set(json.loads(path.read_text(encoding="utf-8")).get("cve_ids", []))
    except (json.JSONDecodeError, OSError):
        return None


def _save_cursor(config: Config, cve_ids: set[str]) -> None:
    path = _cursor_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"cve_ids": sorted(cve_ids)}), encoding="utf-8")


def _to_item(entry: dict, source_name: str) -> Item:
    cve = entry.get("cveID", "")
    vendor = entry.get("vendorProject", "").strip()
    product = entry.get("product", "").strip()
    name = entry.get("vulnerabilityName", "").strip()
    summary = (
        f"{entry.get('shortDescription', '').strip()}"
        f" Required action: {entry.get('requiredAction', '').strip()}"
        f" Due: {entry.get('dueDate', '').strip()}"
    ).strip()
    return Item(
        source=source_name,
        title=f"KEV: {cve} — {vendor} {product} — {name}",
        link=f"https://nvd.nist.gov/vuln/detail/{cve}",
        summary=summary,
        raw_html="",
        published=None,
    )


@fetchers.fetcher("kev")
async def fetch(source: Source, config: Config, client: httpx.AsyncClient) -> list[Item]:
    resp = await client.get(source.url, timeout=20)
    resp.raise_for_status()
    catalog = resp.json()
    entries = {e["cveID"]: e for e in catalog.get("vulnerabilities", []) if e.get("cveID")}
    seen = _load_cursor(config)
    _save_cursor(config, set(entries))
    if seen is None:
        return []  # first run: baseline only
    return [_to_item(entries[cve], source.name) for cve in sorted(set(entries) - seen)]
