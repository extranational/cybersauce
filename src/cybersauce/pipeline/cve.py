"""CVE enrichment: NVD CVSS/vendor lookup (cached, capped) and the digest's
CVE roundup section (built deterministically in code, not by the LLM)."""
from __future__ import annotations

import os
import re
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import httpx

from cybersauce import store
from cybersauce.models import Config
from cybersauce.pipeline.render import escape_mrkdwn, normalize_version_ranges, safe_url

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD allows 5 requests/30s keyless and 50/30s with a key. Pace to just inside
# each so a full budget never trips the limiter, and back off one full window
# when it does anyway.
KEYLESS_INTERVAL = 6.0
KEYED_INTERVAL = 0.6
BACKOFF_SECONDS = 30.0


@dataclass
class CveInfo:
    cve_id: str
    cvss: float | None
    vendor: str
    product: str
    kev: bool = False
    link: str = ""
    title: str = ""


def _parse_nvd(cve_id: str, body: dict) -> CveInfo:
    vulns = body.get("vulnerabilities") or []
    cve_obj = (vulns[0].get("cve") or {}) if vulns else {}
    metrics = cve_obj.get("metrics") or {}
    cvss = None
    # Newest first. CVSS 4.0 is what CNAs now attach to new CVEs, and it is
    # frequently the only metric present — reading V3.x alone silently drops
    # the score. All versions share the 0-10 scale and severity bands, so a
    # mixed-version corpus still compares against one floor.
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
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


def _cache_usable(cached: sqlite3.Row, null_retry_hours: int, now: datetime) -> bool:
    """A cached score is authoritative indefinitely; a cached *miss* expires.

    NVD publishes many CVEs before analysis completes, so a lookup on
    disclosure day legitimately returns no score. Without an expiry that null
    is cached forever and the CVE can never clear a CVSS floor.
    """
    if cached["cvss"] is not None:
        return True
    try:
        fetched = datetime.fromisoformat(cached["fetched_at"])
    except (TypeError, ValueError):
        return False  # unparseable timestamp: treat as stale, re-fetch
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    return now - fetched < timedelta(hours=null_retry_hours)


def lookup(
    conn: sqlite3.Connection,
    cve_ids: list[str],
    config: Config,
    client: httpx.Client,
    *,
    now: datetime | None = None,
    sleep=time.sleep,
) -> dict[str, CveInfo]:
    """Cache-first CVSS/vendor lookup; at most nvd_max_per_run API calls;
    failures are skipped (a missing score renders as '—'). Cached misses
    expire after nvd_null_retry_hours so late NVD scores are picked up.

    Also bounded by wall-clock time (nvd_deadline_seconds): a sustained-429
    run pacing at BACKOFF_SECONDS per id could otherwise run long enough to
    outlive the report run lock's TTL and let a second digest start
    concurrently. Ids not fetched before the deadline are simply absent from
    the returned map, which the CVSS floor gate already treats as held."""
    out: dict[str, CveInfo] = {}
    now = now or datetime.now(timezone.utc)
    budget = int(config.enrichment.get("nvd_max_per_run", 50))
    enabled = bool(config.enrichment.get("nvd_enabled", True))
    null_retry_hours = int(config.enrichment.get("nvd_null_retry_hours", 24))
    deadline_seconds = float(config.enrichment.get("nvd_deadline_seconds", 300))
    start = time.monotonic()
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    interval = KEYED_INTERVAL if api_key else KEYLESS_INTERVAL
    fetched_any = False
    for cve_id in dict.fromkeys(cve_ids):  # dedupe, keep order
        cached = store.cve_cache_get(conn, cve_id)
        if cached is not None and _cache_usable(cached, null_retry_hours, now):
            out[cve_id] = CveInfo(cve_id=cve_id, cvss=cached["cvss"],
                                  vendor=cached["vendor"], product=cached["product"])
            continue
        if not enabled or budget <= 0:
            continue
        if time.monotonic() - start >= deadline_seconds:
            continue  # deadline blown: stop issuing new requests, keep what's fetched
        if fetched_any:
            sleep(interval)      # between requests only; never before the first
        fetched_any = True
        budget -= 1
        try:
            resp = client.get(NVD_URL, params={"cveId": cve_id},
                              headers=headers, timeout=10)
            if resp.status_code == 429:
                # Rate-limited despite pacing: wait one full window and retry
                # once. Previously this fell into the bare except and vanished.
                sleep(BACKOFF_SECONDS)
                resp = client.get(NVD_URL, params={"cveId": cve_id},
                                  headers=headers, timeout=10)
            resp.raise_for_status()
            info = _parse_nvd(cve_id, resp.json())
        except Exception:
            continue  # NVD is best-effort; never blocks the digest
        store.cve_cache_put(conn, cve_id, info.cvss, info.vendor, info.product)
        out[cve_id] = info
    return out


_TITLE_CVE_PREFIX = re.compile(r"^CVE-\d{4}-\d+[\s:—–-]+", re.IGNORECASE)


def _short_title(title: str, is_kev: bool) -> str:
    """Feed titles restated as a bare description: drop the 'KEV: ' marker,
    the leading CVE id ('CVE-2026-53410: ...'), and for KEV rows the
    vendor/product segment already rendered separately."""
    if is_kev:
        parts = title.split(" — ")
        return " — ".join(parts[2:]).strip() if len(parts) >= 3 else ""
    return _TITLE_CVE_PREFIX.sub("", title.strip()).strip()


def entries_from_items(rows: list, results, cvss_map: dict[str, CveInfo]) -> list[CveInfo]:
    entries: dict[str, CveInfo] = {}
    for row in rows:
        r = results.get(row["key"])
        if r is None or r.kind != "cve":
            continue
        title = row["title"]
        is_kev = title.startswith("KEV: ")
        kev_vendor = kev_product = ""
        if is_kev:
            parts = title.split(" — ")
            if len(parts) >= 2:
                vp = parts[1].split(" ", 1)
                kev_vendor = vp[0]
                kev_product = vp[1] if len(vp) > 1 else ""
        short = _short_title(title, is_kev)
        for cve_id in r.cve_ids:
            known = cvss_map.get(cve_id)
            entry = entries.setdefault(
                cve_id,
                CveInfo(
                    cve_id=cve_id,
                    cvss=known.cvss if known else None,
                    vendor=(known.vendor if known and known.vendor else kev_vendor),
                    product=(known.product if known and known.product else kev_product),
                    link=row["link"],
                    title=short,
                ),
            )
            entry.kev = entry.kev or is_kev
            if not entry.title and short:
                entry.title = short
    return list(entries.values())


@dataclass
class FloorVerdict:
    """Row-level outcome of the CVSS gate. Keys are item keys, so the caller
    can write dispositions; allowed_ids filters which CveInfo entries render."""
    publish_keys: list[str] = field(default_factory=list)
    hold_keys: list[str] = field(default_factory=list)
    below_floor_keys: list[str] = field(default_factory=list)
    allowed_ids: set[str] = field(default_factory=set)


def _is_kev_row(row) -> bool:
    return str(row["title"] or "").startswith("KEV: ")


def apply_floor(rows: list, results, cvss_map: dict[str, CveInfo],
                floor: float | None) -> FloorVerdict:
    """Split roundup rows against the CVSS floor.

    Entries are per-CVE-id but dispositions are per row, so a row carrying
    several ids resolves in order, first match wins: any id clearing the floor
    publishes the row (a row of known qualifying severity is never delayed for
    a sibling awaiting a score); otherwise any unscored id holds it; otherwise
    every id is scored and failing, so it is below the floor.

    floor=None disables the gate (nvd_enabled: false) so the section degrades
    to pre-floor behaviour rather than emptying out.
    """
    verdict = FloorVerdict()
    for row in rows:
        result = results.get(row["key"])
        if result is None:
            continue
        ids = list(result.cve_ids)
        if floor is None or _is_kev_row(row):
            verdict.publish_keys.append(row["key"])
            verdict.allowed_ids.update(ids)
            continue
        if not ids:
            # Renders nothing either way. below_floor keeps it out of the
            # pending backlog instead of churning for 48h until it expires.
            verdict.below_floor_keys.append(row["key"])
            continue
        scored = {i: cvss_map[i].cvss for i in ids
                  if i in cvss_map and cvss_map[i].cvss is not None}
        clearing = {i for i, score in scored.items() if score >= floor}
        if clearing:
            verdict.publish_keys.append(row["key"])
            verdict.allowed_ids.update(clearing)
        elif len(scored) < len(ids):
            verdict.hold_keys.append(row["key"])
        else:
            verdict.below_floor_keys.append(row["key"])
    return verdict


def top_headline(entries: list[CveInfo]) -> str | None:
    """Best single headline for a CVE-only digest's MDX title: the highest-CVSS
    entry's short description, else its vendor/product, else the bare CVE id.
    Last-resort title fallback when a roundup-only report has no story block to
    borrow a headline from (mdx.repair_frontmatter). Computed from the entries
    before build_roundup's high-volume rollup collapses them, so it works even
    when the rendered roundup is a per-vendor summary."""
    if not entries:
        return None
    top = max(entries, key=lambda e: e.cvss if e.cvss is not None else -1)
    return top.title or f"{top.vendor} {top.product}".strip() or top.cve_id


def build_roundup(entries: list[CveInfo], rollup_threshold: int = 15) -> str:
    if not entries:
        return ""
    entries = sorted(entries, key=lambda e: -(e.cvss if e.cvss is not None else -1))
    if len(entries) > rollup_threshold:
        by_vendor: dict[str, list[CveInfo]] = {}
        for e in entries:
            by_vendor.setdefault(e.vendor or "Other", []).append(e)
        lines = []
        for vendor, group in sorted(
            by_vendor.items(),
            key=lambda kv: -max((e.cvss if e.cvss is not None else -1) for e in kv[1]),
        ):
            worst = max((e.cvss for e in group if e.cvss is not None), default=None)
            kev_count = sum(1 for e in group if e.kev)
            detail = f"worst {worst}" if worst is not None else "no scores"
            if kev_count:
                detail += f", {kev_count} in KEV"
            lines.append(f"*{escape_mrkdwn(vendor)}*: {len(group)} CVEs ({detail})")
        return "\n".join(lines)
    lines = []
    for e in entries:
        # e.link/title/vendor/product are feed-derived (untrusted): links get
        # the http(s) allowlist (fall back to a bare code-formatted id), text
        # gets mrkdwn-escaped so it can't inject tokens into the digest.
        link = safe_url(e.link)
        parts = [f"<{link}|{e.cve_id}>" if link else f"`{e.cve_id}`"]
        if e.vendor or e.product:
            parts.append(escape_mrkdwn(f"{e.vendor} {e.product}".strip()))
        parts.append(f"CVSS {e.cvss if e.cvss is not None else '—'}")
        if e.title:
            parts.append(
                escape_mrkdwn(normalize_version_ranges(" ".join(e.title.split())))
            )
        line = " — ".join(parts)
        if e.kev:
            line += " [KEV]"
        lines.append(line)
    return "\n".join(lines)
