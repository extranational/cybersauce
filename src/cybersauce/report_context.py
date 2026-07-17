"""Build the placeholder mapping for prompts/report.md."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from cybersauce.models import Config, Item
from cybersauce.segregation import (
    SECURITY_SYSTEM_SUFFIX,
    Envelope,
    wrap_untrusted,
)

ITEMS_JSON_MAX_CHARS = 28_000

USER_MARKER = "---USER---"


def render(template: str, context: dict[str, str]) -> str:
    """Replace {key} tokens literally — no str.format, so JSON braces in the
    template survive untouched."""
    out = template
    for key, value in context.items():
        out = out.replace("{" + key + "}", value)
    return out


def build_envelope(
    template: str, context: dict[str, str], untrusted: set[str]
) -> Envelope:
    """Split a prompt template at the ---USER--- marker into trusted system
    instructions and a user message, wrapping every untrusted placeholder
    value in randomized session delimiters."""
    if USER_MARKER not in template:
        raise ValueError(f"template is missing the {USER_MARKER} marker")
    system_part, user_part = template.split(USER_MARKER, 1)
    trusted_context = {k: v for k, v in context.items() if k not in untrusted}
    user_context = {
        k: (wrap_untrusted(v) if k in untrusted else v) for k, v in context.items()
    }
    system = render(system_part, trusted_context).strip()
    return Envelope(
        system=f"{system}\n\n{SECURITY_SYSTEM_SUFFIX}",
        user=render(user_part, user_context).strip(),
    )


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


def build_context(
    items: list[Item],
    errors: list[str],
    expired_count: int,
    source_count: int,
    config: Config,
    now: datetime,
) -> dict[str, str]:
    return {
        "timestamp": format_timestamp(now, config.timezone),
        "item_count": str(len(items)),
        "dedup_note": (
            f" ({expired_count} stale items aged out of the backlog)"
            if expired_count
            else ""
        ),
        "items_json": items_to_json(items),
        "errors": ", ".join(errors[:5]) if errors else "None",
        "source_count": str(source_count),
    }


def build_assembly_context(
    story_blocks: list[str],
    roundup_lines: list[str],
    cve_roundup: str,
    digest_kind: str,
    timestamp: str,
    source_count: str,
) -> dict[str, str]:
    return {
        "digest_kind": digest_kind,
        "timestamp": timestamp,
        "source_count": source_count,
        "story_count": str(len(story_blocks)),
        "story_blocks": "\n\n".join(story_blocks) or "(none)",
        "cve_roundup": cve_roundup or "(none)",
        "oneliner_count": str(len(roundup_lines)),
        "roundup_lines": "\n".join(roundup_lines) or "(none)",
    }


def load_template(root: Path) -> str:
    return (root / "prompts" / "report.md").read_text(encoding="utf-8")
