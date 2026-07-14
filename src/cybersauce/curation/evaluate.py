"""History fetch and corpus metrics for candidate evaluation.

Metrics are deliberately embedding-free in v1: normalized-URL matches,
shared outbound links, and difflib title similarity against the vetted
corpus.
"""
from __future__ import annotations

import difflib
import re
import sqlite3
from dataclasses import dataclass, replace
from datetime import datetime, timezone

import httpx

from cybersauce.config import source_from_candidate
from cybersauce.fetchers import FETCHERS
from cybersauce.models import Config, Item
from cybersauce.pipeline.dedupe import item_key

MAX_HISTORY_POSTS = 50
HREF_RE = re.compile(r'href=["\'](https?://[^"\']+)["\']', re.I)


@dataclass
class Metrics:
    posts: int
    overlap_rate: float
    novelty_rate: float
    scoop_rate: float
    cadence_per_week: float
    quarantined: int = 0

    def as_dict(self) -> dict:
        return {
            "posts": self.posts,
            "overlap_rate": round(self.overlap_rate, 2),
            "novelty_rate": round(self.novelty_rate, 2),
            "scoop_rate": round(self.scoop_rate, 2),
            "cadence_per_week": round(self.cadence_per_week, 1),
            "quarantined_posts": self.quarantined,
        }


async def fetch_history(
    candidate: sqlite3.Row, config: Config, client: httpx.AsyncClient
) -> list[Item]:
    """~history_days of posts via the ordinary fetchers. Raises on failure —
    the caller auto-rejects unfetchable candidates."""
    source = source_from_candidate(
        candidate["kind"], candidate["handle"], candidate["url"]
    )
    history_config = replace(
        config, lookback_hours=int(config.curation.get("history_days", 30)) * 24
    )
    items = await FETCHERS[source.type](source, history_config, client)
    return items[:MAX_HISTORY_POSTS]


def _norm_url(url: str) -> str:
    url = url.strip().split("#")[0].rstrip("/")
    url = re.sub(r"[?&](utm_[^&]+|ref=[^&]+)", "", url)
    return url.lower()


def _parse_dt(value) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        dt = datetime.fromisoformat(value)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def compute_metrics(
    posts: list[dict],
    corpus: list[sqlite3.Row],
    title_similarity: float,
    quarantined: int = 0,
) -> Metrics:
    """`posts`: dicts with title/link/published (from candidate_items rows or
    in-memory Items on dry runs). `corpus`: vetted items rows."""
    if not posts:
        return Metrics(0, 0.0, 0.0, 0.0, 0.0, quarantined)

    corpus_keys = {r["key"] for r in corpus}
    corpus_outbound: set[str] = set()
    for r in corpus:
        for href in HREF_RE.findall(r["raw_html"] or ""):
            corpus_outbound.add(_norm_url(href))
    corpus_titles = [
        (r["title"].lower(), _parse_dt(r["first_seen"])) for r in corpus
    ]
    corpus_seen_by_key = {r["key"]: _parse_dt(r["first_seen"]) for r in corpus}

    overlapped = 0
    scoops = 0
    for post in posts:
        url = _norm_url(post.get("link") or "")
        title = (post.get("title") or "").lower()
        published = _parse_dt(post.get("published"))
        matched_seen: datetime | None = None
        matched = False

        if url and url in corpus_keys:
            matched = True
            matched_seen = corpus_seen_by_key.get(url)
        elif url and url in corpus_outbound:
            matched = True
        elif title:
            for corpus_title, seen in corpus_titles:
                if difflib.SequenceMatcher(None, title, corpus_title).ratio() >= title_similarity:
                    matched = True
                    matched_seen = seen
                    break

        if matched:
            overlapped += 1
            # Scoop: the candidate published before we first saw the story
            if published and matched_seen and published < matched_seen:
                scoops += 1

    overlap_rate = overlapped / len(posts)
    dates = sorted(d for d in (_parse_dt(p.get("published")) for p in posts) if d)
    cadence = 0.0
    if len(dates) >= 2:
        span_days = max((dates[-1] - dates[0]).total_seconds() / 86400, 1.0)
        cadence = len(dates) / span_days * 7
    elif dates:
        cadence = 1.0

    return Metrics(
        posts=len(posts),
        overlap_rate=overlap_rate,
        novelty_rate=1 - overlap_rate,
        scoop_rate=scoops / overlapped if overlapped else 0.0,
        cadence_per_week=cadence,
        quarantined=quarantined,
    )
