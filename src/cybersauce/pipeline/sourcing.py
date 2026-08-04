"""Source identification for enrichment.

Pure functions, no network and no LLM. The job is to decide, from a coverage
article's own markup, which outbound link is the primary document the article
is reporting on.

The signal is relational, never reputational: a source is a link that leaves
the outlet's own site, sits in a sentence that attributes the reporting to
someone, and points at a domain matching the organization the article names.
Domain allowlists were tried and rejected — a primary source lives anywhere
(web-assets.claroty.com, jesta.ai), and cisa.gov is simultaneously one of our
configured news feeds and a legitimate primary source.
"""
from __future__ import annotations

from urllib.parse import urlparse

# Multi-part public suffixes common enough to matter here. Not exhaustive: a
# full PSL would mean a new dependency for a marginal gain, and a miss only
# makes same_site() stricter (two unrelated sites look different), never looser.
_MULTI_TLD = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "co.za", "com.br", "co.in",
}


def registrable(url: str) -> str:
    """Registrable domain of a URL, or '' when it has no host."""
    host = urlparse(url).netloc.lower().split(":")[0]
    if not host:
        return ""
    labels = host.split(".")
    if len(labels) < 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_TLD and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def same_site(a: str, b: str) -> bool:
    """True when both URLs share a registrable domain."""
    ra, rb = registrable(a), registrable(b)
    return bool(ra) and ra == rb
