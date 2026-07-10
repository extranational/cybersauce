"""Tenable Connect Vulnerability Watch board via the Khoros LiQL API.

The crawler Bearer token is embedded in the page's __NEXT_DATA__ JSON and
must be fetched fresh each run.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import httpx
from bs4 import BeautifulSoup

from cybersauce import fetchers
from cybersauce.models import Config, Item, Source

LIQL_QUERY = (
    "SELECT id,subject,post_time,view_href,body "
    "FROM messages WHERE board.id = 'vulnerability-watch' "
    "ORDER BY post_time DESC LIMIT 20"
)
SUMMARY_CHARS = 800


def extract_token(html: str) -> str:
    match = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', html, re.S)
    if not match:
        raise ValueError("could not find __NEXT_DATA__ in page")
    next_data = json.loads(match.group(1))
    token = (
        next_data.get("props", {})
        .get("pageProps", {})
        .get("authToken", {})
        .get("token", "")
    )
    if not token:
        raise ValueError("could not extract auth token from page")
    return token


def parse_messages(data: dict, source_name: str, lookback_hours: int) -> list[Item]:
    if data.get("status") != "success":
        raise ValueError(f"API error: {data.get('message', 'unknown')}")
    cutoff = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    items: list[Item] = []
    for msg in data.get("data", {}).get("items", []):
        try:
            published = datetime.fromisoformat(msg.get("post_time", ""))
            if published.tzinfo is None:
                published = published.replace(tzinfo=timezone.utc)
        except ValueError:
            published = None
        if published is not None and published < cutoff:
            continue
        body_html = msg.get("body", "")
        summary = ""
        if body_html:
            soup = BeautifulSoup(body_html, "html.parser")
            summary = soup.get_text(separator=" ", strip=True)[:SUMMARY_CHARS]
        items.append(
            Item(
                source=source_name,
                title=msg.get("subject", "No Title").strip(),
                link=msg.get("view_href", ""),
                summary=summary,
                raw_html=body_html,
                published=published,
            )
        )
    return items


@fetchers.fetcher("tenable_connect")
def fetch(source: Source, config: Config) -> list[Item]:
    headers = {"User-Agent": fetchers.UA}
    page = httpx.get(source.url, follow_redirects=True, timeout=10, headers=headers)
    page.raise_for_status()
    token = extract_token(page.text)

    api_url = f"https://connect.tenable.com/api/2.0/search?q={quote(LIQL_QUERY)}"
    resp = httpx.get(
        api_url,
        timeout=10,
        headers={**headers, "Authorization": token},
    )
    resp.raise_for_status()
    return parse_messages(resp.json(), source.name, config.lookback_hours)
