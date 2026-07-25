"""InfraTrust hardware/firmware advisory API fetcher.

infra-trust.org is a client-rendered SPA with no feed, but its backing JSON API
is public and unauthenticated. We query the advisory list newest-first over the
lookback window and turn each row into an Item pointing at the vendor's own
advisory.

The API's `published` field is date-granular, so the window is expressed as a
date on both sides: `published_from` server-side, and a date-vs-date cutoff
locally (comparing a midnight-UTC timestamp against an hours-based cutoff would
drop everything published today).

Because `published` is the advisory's own date rather than an ingest timestamp,
a short global `lookback_hours` never sees a backfilled advisory. Sources can
widen just this window with `lookback_days:` in sources.yaml.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import httpx

from cybersauce import fetchers
from cybersauce.models import Config, Item, Source

# The API rejects limit > 200 with a 422. Volume is a handful of advisories a
# week, so one page covers any realistic lookback without paging.
MAX_LIMIT = 200


def lookback_cutoff(source: Source, config: Config) -> date:
    """Start of the window as a date. `lookback_days` in a source's extra wins
    over the global lookback_hours; the key being present at all means an
    override was intended, so a null or nonsense value is an error rather than
    a silent fallback."""
    if "lookback_days" not in source.extra:
        return (datetime.now(timezone.utc) - timedelta(hours=config.lookback_hours)).date()
    raw = source.extra["lookback_days"]
    try:
        days = int(raw)
        if days <= 0 or days != float(raw):
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError(
            f"lookback_days must be a positive integer, got {raw!r}"
        ) from None
    return (datetime.now(timezone.utc) - timedelta(days=days)).date()


def _vendor_name(vendor_id: str) -> str:
    """"extreme_networks" -> "Extreme Networks". Good enough for LLM context;
    the /api/vendors display names aren't worth a second request."""
    return vendor_id.replace("_", " ").title()


def _parse_published(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _summary(row: dict) -> str:
    """Fold the row's risk metrics into prose — this is what triage and the
    report LLM see, so null fields are omitted rather than rendered as None."""
    parts = [f"{_vendor_name(row.get('vendor_id', ''))} advisory {row.get('advisory_number', '')}."]
    severity = row.get("cvss_severity") or row.get("vendor_severity")
    max_cvss = row.get("max_cvss")
    if severity and max_cvss is not None:
        parts.append(f"Severity: {severity} (CVSS {max_cvss}).")
    elif severity:
        parts.append(f"Severity: {severity}.")
    cve_count = row.get("cve_count") or 0
    if cve_count:
        parts.append(f"{cve_count} CVE{'s' if cve_count != 1 else ''}.")
    epss = row.get("epss")
    if epss is not None:
        parts.append(f"EPSS: {epss * 100:.1f}%.")
    exploited = row.get("exploited_in")
    if exploited:
        parts.append(f"Known exploited: {exploited}.")
    return " ".join(p for p in parts if p).strip()


def parse_advisories(payload: object, source_name: str, cutoff: date) -> list[Item]:
    if not isinstance(payload, list):
        raise ValueError("expected a list of advisories")
    items: list[Item] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        published = _parse_published(row.get("published"))
        # Undated advisories pass through; the items table prevents repeats.
        if published is not None and published.date() < cutoff:
            continue
        items.append(
            Item(
                source=source_name,
                title=(row.get("title") or "No Title").strip(),
                link=row.get("advisory_url", ""),
                summary=_summary(row),
                raw_html="",
                published=published,
            )
        )
    return items


@fetchers.fetcher("infratrust")
async def fetch(source: Source, config: Config, client: httpx.AsyncClient) -> list[Item]:
    # One cutoff for both the server filter and the local one: computing them
    # separately risks a midnight rollover landing between the two.
    cutoff = lookback_cutoff(source, config)
    resp = await client.get(
        f"{source.url.rstrip('/')}/api/advisories",
        params={
            "published_from": cutoff.isoformat(),
            "sort_by": "published",
            "order": "desc",
            "limit": MAX_LIMIT,
        },
        timeout=20,
    )
    resp.raise_for_status()
    return parse_advisories(resp.json(), source.name, cutoff)
