"""Slack delivery: chunk on section headers, post sequentially."""
from __future__ import annotations

import re

from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError

# Slack rejects messages past ~4000 chars; 3900 leaves headroom for the
# "(2/3)\n" numbering prefix added to continuation chunks.
CHUNK_LIMIT = 3900

# Section headers look like "🚨 *ACTIVE EXPLOITS & INCIDENTS*" — a short
# non-word prefix (emoji) followed by a fully bold line.
_HEADER_RE = re.compile(r"^\W{0,4}\*[^*]+\*\s*$")


def chunk(report: str, limit: int = CHUNK_LIMIT) -> list[str]:
    """Split a report into <=limit chunks, preferring section boundaries."""
    if len(report) <= limit:
        return [report]

    # Group lines into sections at header lines
    sections: list[str] = []
    current: list[str] = []
    for line in report.split("\n"):
        if _HEADER_RE.match(line) and current:
            sections.append("\n".join(current))
            current = []
        current.append(line)
    if current:
        sections.append("\n".join(current))

    # Hard-split any single oversized section on newlines
    pieces: list[str] = []
    for section in sections:
        while len(section) > limit:
            cut = section.rfind("\n", 0, limit)
            if cut <= 0:
                cut = limit
            pieces.append(section[:cut])
            section = section[cut:].lstrip("\n")
        pieces.append(section)

    # Pack greedily
    chunks: list[str] = []
    buf = ""
    for piece in pieces:
        candidate = f"{buf}\n{piece}" if buf else piece
        if len(candidate) > limit and buf:
            chunks.append(buf)
            buf = piece
        else:
            buf = candidate
    if buf:
        chunks.append(buf)

    if len(chunks) > 1:
        chunks = [
            c if i == 0 else f"({i + 1}/{len(chunks)})\n{c}" for i, c in enumerate(chunks)
        ]
    return chunks


def post(report: str, channel: str, token: str) -> int:
    """Post the (possibly chunked) report; returns the number of messages."""
    client = WebClient(token=token)
    parts = chunk(report)
    for part in parts:
        try:
            client.chat_postMessage(
                channel=channel, text=part, unfurl_links=False, unfurl_media=False
            )
        except SlackApiError as e:
            raise RuntimeError(f"Slack post failed: {e.response['error']}") from e
    return len(parts)
