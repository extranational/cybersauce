"""Build the placeholder mapping for prompts/report.md."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from cybersauce.models import Candidate, Config, Item

ITEMS_JSON_MAX_CHARS = 28_000


def render(template: str, context: dict[str, str]) -> str:
    """Replace {key} tokens literally — no str.format, so JSON braces in the
    template survive untouched."""
    out = template
    for key, value in context.items():
        out = out.replace("{" + key + "}", value)
    return out


def format_timestamp(now: datetime, tz_name: str) -> str:
    """'July 9, 2026 — 1:05 PM PDT' without platform-specific strftime codes."""
    local = now.astimezone(ZoneInfo(tz_name))
    hour = local.hour % 12 or 12
    ampm = "AM" if local.hour < 12 else "PM"
    return (
        f"{local.strftime('%B')} {local.day}, {local.year} — "
        f"{hour}:{local.minute:02d} {ampm} {local.strftime('%Z')}"
    )


def items_to_json(items: list[Item]) -> str:
    payload = [
        {
            "source": i.source,
            "title": i.title,
            "link": i.link,
            "summary": i.summary,
            "pub_date": i.published.strftime("%Y-%m-%d %H:%M UTC") if i.published else "recent",
        }
        for i in items
    ]
    return json.dumps(payload, indent=2, ensure_ascii=False)[:ITEMS_JSON_MAX_CHARS]


def candidates_block(candidates: list[Candidate]) -> str:
    if not candidates:
        return ""
    lines = [
        "PROPOSED NEW SOURCES — judge each in your verdicts block:",
    ]
    for c in candidates:
        sightings = ", ".join(c.sightings[:3])
        lines.append(f"- [{c.kind}] {c.handle} ({c.url}) — sighted in: {sightings}")
    return "\n".join(lines)


def build_context(
    items: list[Item],
    errors: list[str],
    candidates: list[Candidate],
    skipped_count: int,
    source_count: int,
    config: Config,
    now: datetime,
) -> dict[str, str]:
    return {
        "timestamp": format_timestamp(now, config.timezone),
        "item_count": str(len(items)),
        "dedup_note": (
            f" ({skipped_count} already-seen items filtered out)" if skipped_count else ""
        ),
        "items_json": items_to_json(items),
        "errors": ", ".join(errors[:5]) if errors else "None",
        "candidates_block": candidates_block(candidates),
        "source_count": str(source_count),
    }


def load_template(root: Path) -> str:
    return (root / "prompts" / "report.md").read_text(encoding="utf-8")
