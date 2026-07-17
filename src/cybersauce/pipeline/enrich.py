"""Story enrichment: web search, citation-following page fetches, and one LLM
call per publishable story that picks best coverage + original source and
writes the standardized summary. Everything here is best-effort — any failure
degrades to the unenriched fallback; nothing raises out of the stage."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

import httpx
from bs4 import BeautifulSoup

from cybersauce.models import Config
from cybersauce.pipeline import websearch
from cybersauce.pipeline.synthesize import synthesize
from cybersauce.pipeline.triage import Cluster
from cybersauce.report_context import build_envelope
from cybersauce.screen.heuristics import HeuristicScreener

PAGE_CHARS = 8000
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")


def extract_urls(text: str) -> list[str]:
    return list(dict.fromkeys(m.group(0).rstrip(".,;") for m in _URL_RE.finditer(text)))


def fetch_readable(url: str, client: httpx.Client, config: Config) -> str | None:
    """Fetched pages are transient (never stored as items) but still pass the
    heuristic screen — a hard signal discards the page entirely."""
    try:
        resp = client.get(url, timeout=10)
        resp.raise_for_status()
    except Exception:
        return None
    if "html" not in resp.headers.get("content-type", "html"):
        return None
    text = BeautifulSoup(resp.text, "html.parser").get_text(separator=" ", strip=True)
    text = text[:PAGE_CHARS]
    try:
        result = HeuristicScreener(config.screen).scan({"content": text}, kind="enrichment_page")
        if any(s.severity == "hard" for s in result.signals):
            return None
    except Exception:
        return None  # screener crash: fail CLOSED for transient pages
    return text
