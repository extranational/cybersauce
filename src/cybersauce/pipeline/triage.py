"""Triage: one cheap LLM pass scoring, clustering, and classifying pending
items before any expensive enrichment. Selection judgments live HERE, not in
the report prompt."""
from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from cybersauce.models import Config
from cybersauce.pipeline.synthesize import synthesize
from cybersauce.report_context import build_envelope

KINDS = {"exploit-activity", "cve", "breach", "research", "advisory", "noise"}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")

SUMMARY_TRIM = 300
TITLE_MAX_CHARS = 120
_URL_TITLE_RE = re.compile(r"^https?://\S+$")
# Fetcher defaults, not headlines. Mastodon carries no per-post title, so the
# RSS default lands on every toot from every account; the WordPress and Tenable
# fetchers use the same stand-in when a record omits its title.
PLACEHOLDER_TITLES = {"no title", "untitled", "untitled item", "(no title)"}


@dataclass
class TriageResult:
    impact: int
    cve_ids: list[str] = field(default_factory=list)
    cluster: str = ""
    kind: str = "research"
    low_coverage: bool = False
    duplicate_of: str | None = None
    material_update: bool = False
    update_reason: str = ""


def _clip(text: str) -> str:
    """One line, at most TITLE_MAX_CHARS, never cut mid-word. A link-dump toot
    has no sentence break at all, so without a cap its whole summary becomes
    the title."""
    text = " ".join(text.split())
    if len(text) <= TITLE_MAX_CHARS:
        return text if text.endswith(".") else text + "."
    return text[:TITLE_MAX_CHARS].rsplit(" ", 1)[0].rstrip(" ,;:-–—") + "…"


def sanitize_title(title: str, summary: str, link: str) -> str:
    """Raw-URL, placeholder, or empty titles get a readable stand-in (spec §1)."""
    title = title.strip()
    if (title and not _URL_TITLE_RE.match(title)
            and title.lower() not in PLACEHOLDER_TITLES):
        return title
    first_sentence = summary.strip().split(". ")[0].strip()
    if first_sentence:
        return _clip(first_sentence)
    slug = link.rstrip("/").rsplit("/", 1)[-1]
    return slug or title or "untitled item"


def _default(row) -> TriageResult:
    return TriageResult(impact=5, cluster=row["title"], kind="research")


def _parse_entry(entry: dict, row, known_fingerprints: set[str] = frozenset()) -> TriageResult:
    result = _default(row)
    try:
        result.impact = max(0, min(10, int(entry.get("impact"))))
    except (TypeError, ValueError):
        return result  # unusable entry: keep every default
    result.cve_ids = [c for c in entry.get("cve_ids", []) if isinstance(c, str) and CVE_RE.fullmatch(c)]
    cluster = entry.get("cluster")
    result.cluster = cluster.strip() if isinstance(cluster, str) and cluster.strip() else row["title"]
    kind = entry.get("kind")
    result.kind = kind if kind in KINDS else "research"
    result.low_coverage = bool(entry.get("low_coverage", False))
    # Only a fingerprint we actually showed the model counts: an invented one
    # would silently suppress a story that was never published.
    dup = entry.get("duplicate_of")
    result.duplicate_of = dup if isinstance(dup, str) and dup in known_fingerprints else None
    result.material_update = bool(entry.get("material_update", False)) and result.duplicate_of is not None
    reason = entry.get("update_reason", "")
    result.update_reason = reason if isinstance(reason, str) else ""
    return result


def _story_age_label(row, now: datetime | None) -> str:
    """How long ago a story first broke, for the triage prompt. The age is what
    lets the model separate genuinely new coverage from late commentary on a
    weeks-old incident."""
    try:
        raw = row["first_reported"] or ""
    except (IndexError, KeyError, TypeError):
        raw = ""
    try:
        first = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return "first reported unknown"
    date = first.date().isoformat()
    if now is None:
        return f"first reported {date}"
    return f"first reported {date} ({(now - first).days}d ago)"


def format_story_index(candidates, now: datetime | None = None) -> str:
    """Render already-reported stories for the triage prompt, one per line, each
    tagged with how long ago it first broke. Empty index -> "(none)" sentinel."""
    if not candidates:
        return "(none)"
    return "\n".join(
        f"{r['fingerprint']} | {r['headline']} | {r['cve_ids']} | {_story_age_label(r, now)}"
        for r in candidates
    )


def _strip_fences(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return text


@dataclass
class Cluster:
    label: str
    impact: int
    kind: str
    cve_ids: list[str]
    keys: list[str]
    rows: list
    low_coverage: bool = False
    is_update: bool = False
    update_reason: str = ""
    is_duplicate: bool = False
    duplicate_of: str | None = None  # fingerprint the model matched, when it did


def build_clusters(rows: list, results: dict[str, TriageResult]) -> list[Cluster]:
    by_label: dict[str, Cluster] = {}
    for row in rows:
        r = results.get(row["key"])
        if r is None:
            continue
        c = by_label.get(r.cluster)
        if c is None:
            c = Cluster(label=r.cluster, impact=r.impact, kind=r.kind,
                        cve_ids=list(r.cve_ids), keys=[], rows=[])
            by_label[r.cluster] = c
        if r.impact > c.impact:
            c.impact, c.kind = r.impact, r.kind
        c.cve_ids = sorted(set(c.cve_ids) | set(r.cve_ids))
        c.keys.append(row["key"])
        c.rows.append(row)
        c.low_coverage = c.low_coverage or r.low_coverage
        if r.material_update:
            c.is_update, c.update_reason = True, r.update_reason
        if r.duplicate_of is not None:
            c.is_duplicate = True
            c.duplicate_of = c.duplicate_of or r.duplicate_of
    return sorted(by_label.values(), key=lambda c: -c.impact)


def run_triage(
    rows: list[sqlite3.Row], index_rows: list[sqlite3.Row], config: Config,
    now: datetime | None = None,
) -> dict[str, TriageResult]:
    """Score every row; returns {item key: TriageResult}. Batch failures fall
    back to defaults for that batch — triage never raises."""
    # imported here: stories imports Cluster from this module
    from cybersauce.pipeline import stories

    if now is None:
        now = datetime.now(timezone.utc)
    template = (config.root / "prompts" / "triage.md").read_text(encoding="utf-8")
    batch_size = config.triage.batch_size
    index_max = config.triage.story_index_max
    model = config.triage.model
    results: dict[str, TriageResult] = {}

    for start in range(0, len(rows), batch_size):
        batch = rows[start : start + batch_size]
        # Show the model only stories plausibly related to this batch. The full
        # index reaches hundreds of rows (~24k tokens), which buries the real
        # match and makes duplicate detection miss almost everything.
        batch_tokens = [
            stories.label_tokens(f"{row['title']} {row['summary'] or ''}")
            | set(CVE_RE.findall(f"{row['title']} {row['summary'] or ''} {row['link']}"))
            for row in batch
        ]
        candidates = stories.candidates_for(batch_tokens, index_rows, index_max)
        known_fingerprints = {r["fingerprint"] for r in candidates}
        index_lines = format_story_index(candidates, now)
        payload = [
            {
                "id": f"i{start + i}",
                "source": row["source"],
                "title": row["title"],
                "link": row["link"],
                "summary": (row["summary"] or "")[:SUMMARY_TRIM],
            }
            for i, row in enumerate(batch)
        ]
        envelope = build_envelope(
            template,
            {
                "story_index": index_lines,
                "items_json": json.dumps(payload, indent=2, ensure_ascii=False),
                "today": now.date().isoformat(),
            },
            untrusted={"items_json"},
        )
        try:
            raw = synthesize(
                envelope, config, model=model, max_tokens=4000,
                # The configured triage model may be a reasoning model; without
                # a cap it spends its whole token budget thinking and returns
                # empty (finish_reason=length, reasoning_tokens≈max_tokens),
                # which silently defaults every item to impact-5/research —
                # exactly the digest-noise regression seen 2026-09-01. 1000 is
                # ample for this classification task and leaves the rest for
                # the JSON payload.
                reasoning={"max_tokens": 1000},
            )
            parsed = json.loads(_strip_fences(raw))
            if not isinstance(parsed, dict):
                raise ValueError("triage output is not a JSON object")
        except Exception as e:
            print(f"triage: batch failed ({e}); defaulting {len(batch)} item(s)")
            parsed = {}
        for i, row in enumerate(batch):
            entry = parsed.get(f"i{start + i}")
            results[row["key"]] = (
                _parse_entry(entry, row, known_fingerprints)
                if isinstance(entry, dict) else _default(row)
            )
    return results
