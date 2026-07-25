"""WordPress REST API fetcher.

Most security blogs run WordPress, and its `/wp-json/wp/v2/posts` endpoint is
public, unauthenticated JSON that beats the same site's RSS feed on every axis
we care about: it takes a server-side date filter (RSS hands you the latest N
posts and nothing else), it reports UTC timestamps in `date_gmt`, and `_fields`
trims the response to the five keys we read instead of shipping the full
rendered body plus SEO metadata for every post.

`url` in sources.yaml is the site root; the fetcher appends the REST path.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
from bs4 import BeautifulSoup

from cybersauce import fetchers
from cybersauce.fetchers.rss import SUMMARY_CHARS
from cybersauce.models import Config, Item, Source

REST_PATH = "/wp-json/wp/v2/posts"

# Only the keys we map to an Item — a full post row is ~20KB of rendered body
# and Yoast metadata, versus ~700 bytes trimmed.
FIELDS = "id,date_gmt,link,title,excerpt"

# Posts come back newest-first, so the window's items are always at the head.
# 50 covers a high-volume site (~20 posts/day) across the widened filter below
# with room to spare; the API caps per_page at 100.
MAX_ENTRIES = 50

# WP's `after` filter compares against post_date, which is in the *site's* own
# timezone, while `date_gmt` in the response is UTC. Rather than guess the
# offset, widen the server-side filter by the largest one that exists and let
# the local date_gmt comparison make the cut exact.
MAX_TZ_OFFSET_HOURS = 14


def _rendered(field: object) -> str:
    """WP wraps display strings as {"rendered": "<p>..."}."""
    if isinstance(field, dict):
        return field.get("rendered") or ""
    return field if isinstance(field, str) else ""


def _text(html: str, limit: int | None = None) -> str:
    """Rendered fields are HTML even when they look like plain text — titles
    carry entities (&#8217;) and excerpts carry markup."""
    if not html:
        return ""
    text = BeautifulSoup(html, "html.parser").get_text(separator=" ", strip=True)
    return text[:limit] if limit else text


def _parse_published(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        # date_gmt is UTC by definition but serialized without an offset.
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def parse_posts(payload: object, source_name: str, cutoff: datetime) -> list[Item]:
    if not isinstance(payload, list):
        raise ValueError("expected a list of posts")
    items: list[Item] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        published = _parse_published(row.get("date_gmt"))
        # Undated posts pass through; the items table prevents repeats.
        if published is not None and published < cutoff:
            continue
        excerpt = _rendered(row.get("excerpt"))
        items.append(
            Item(
                source=source_name,
                title=_text(_rendered(row.get("title"))) or "No Title",
                link=row.get("link", ""),
                summary=_text(excerpt, SUMMARY_CHARS),
                raw_html=excerpt,
                published=published,
            )
        )
    return items


@fetchers.fetcher("wordpress")
async def fetch(source: Source, config: Config, client: httpx.AsyncClient) -> list[Item]:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=config.lookback_hours)
    server_cutoff = cutoff - timedelta(hours=MAX_TZ_OFFSET_HOURS)
    resp = await client.get(
        source.url.rstrip("/") + REST_PATH,
        params={
            "after": server_cutoff.replace(tzinfo=None).isoformat(),
            "orderby": "date",
            "order": "desc",
            "per_page": MAX_ENTRIES,
            "_fields": FIELDS,
        },
        timeout=20,
    )
    resp.raise_for_status()
    return parse_posts(resp.json(), source.name, cutoff)
