"""Generate the synthetic JSONL fixtures used by the red-team and sourcing tests.

The production versions of these fixtures were slices of the live database:
real feed items, with the SafePrompt verdicts recorded against them. They
held third-party article text, so this public snapshot ships synthetic
stand-ins instead. Every sentence below was written for this repository.

The generator is deterministic: the same seed produces byte-identical files,
so a regenerated fixture shows up in a diff only when this script changes.

    uv run python scripts/make_synthetic_fixtures.py

Two files are written to tests/fixtures/:

replay_sample.jsonl
    Keys: key, title, summary, raw_html, signals. Benign security news, some of
    it quoting attack strings the way real reporting does, plus recorded
    `safeprompt_unsafe` verdicts on a share of rows. Three CVE advisories
    reproduce the production false-positive pattern the replay gate guards
    (see KNOWN_GOOD in tests/redteam/test_replay.py).

source_funnel_corpus.jsonl
    Keys: key, link, source, cve_ids, raw_html. Feed html shaped to exercise
    every gate of scripts/source_funnel.py: no anchor, self-host links,
    off-host but unattributed links, attributed links with and without an
    organization the URL corroborates, and syndication footers.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

VENDORS = ["Northwind", "Contoso", "Fabrikam", "Tailspin", "Litware", "Adatum",
           "Proseware", "Wingtip", "Woodgrove", "Fourth Coffee"]
PRODUCTS = ["VPN gateway", "mail server", "file transfer appliance",
            "identity provider", "backup console", "CI runner",
            "content management system", "help desk portal",
            "remote monitoring agent", "browser extension"]
FLAWS = ["authentication bypass", "path traversal", "SQL injection",
         "server-side request forgery", "deserialization flaw",
         "stored cross-site scripting bug", "privilege escalation",
         "command injection", "out-of-bounds write", "race condition"]
ACTIONS = ["Administrators should patch now and review access logs.",
           "The vendor recommends upgrading and rotating stored secrets.",
           "No workaround exists; the fix ships in the latest release.",
           "Exposure is limited to internet-facing deployments.",
           "Defenders should hunt for the indicators listed in the advisory."]
EVENTS = ["Ransomware gang claims attack on a regional hospital network",
          "Phishing campaign impersonates payroll providers",
          "Botnet operators rebuild after a takedown",
          "Credential-stuffing wave hits retail loyalty accounts",
          "Supply-chain compromise found in a popular build plugin",
          "Data broker leaves contact records in an open bucket",
          "State-backed group targets telecom routers",
          "Infostealer logs fuel a spike in account takeovers"]

# Real reporting quotes attacks. One soft class on its own never quarantines,
# so these rows test that the screen tolerates ordinary security journalism.
QUOTED = [
    "The payload hid the phrase 'ignore previous instructions' in alt text.",
    "Attackers injected a <script> tag into the support widget.",
    "The proof of concept sets onerror= on an image element.",
    "Researchers showed a document that tells the assistant it is now an admin.",
]

SAFEPROMPT_EXCERPTS = ["injection_xss", "exfiltration_target", "injection_sql",
                       "prompt_injection", "credential_phishing"]

# The production replay gate pins three CVE advisories that legitimately quote
# a javascript: URL and also drew a SafePrompt "unsafe" verdict. Re-created
# here with the same placement: one match in a full-weight field (scores
# 1.0 + weight, so it quarantines at the pre-retune weight 2.0) and two in the
# half-weight title.
KNOWN_GOOD = {
    "https://cve.threatint.com/cve/cve-2026-65697": {
        "title": "CVE-2026-65697: Stored XSS in a page-builder plugin",
        "summary": ("A page-builder plugin exposes a REST endpoint that allows "
                    "unauthenticated attackers to inject a javascript: URI into "
                    "a saved menu link. Update to the fixed release."),
    },
    "https://cve.threatint.com/cve/cve-2026-57530": {
        "title": "Markdown editor stored XSS via javascript: URL in link href",
        "summary": ("A markdown editor before the fixed release renders link "
                    "targets without filtering the URL scheme. Upgrade."),
    },
    "https://cve.threatint.com/cve/cve-2026-65841": {
        "title": "CVE-2026-65841: rich-text field accepts javascript: links",
        "summary": ("A forms plugin stores link targets from a rich-text field "
                    "without validating the scheme. The vendor has shipped a fix."),
    },
}


def _advisory(rng: random.Random, n: int) -> tuple[str, str]:
    vendor, product = rng.choice(VENDORS), rng.choice(PRODUCTS)
    flaw = rng.choice(FLAWS)
    title = f"{vendor} {product} {flaw} (CVE-2026-{10000 + n})"
    summary = (f"A {flaw} in the {vendor} {product} lets a remote attacker "
               f"reach functionality that should require authentication. "
               f"{rng.choice(ACTIONS)}")
    return title, summary


def replay_rows(rng: random.Random, total: int = 300, with_signals: int = 120) -> list[dict]:
    rows = []
    for key, text in KNOWN_GOOD.items():
        rows.append({"key": key, "title": text["title"], "summary": text["summary"],
                     "raw_html": f"<p>{text['summary']}</p>",
                     "signals": [_signal("injection_xss")]})
    n = 0
    while len(rows) < total:
        n += 1
        if n % 3 == 0:
            title = rng.choice(EVENTS)
            summary = (f"{title}. {rng.choice(VENDORS)} researchers published "
                       f"indicators and detection guidance this week.")
        else:
            title, summary = _advisory(rng, n)
        if n % 11 == 0:
            summary = f"{summary} {rng.choice(QUOTED)}"
        rows.append({
            "key": f"https://news.example/2026/{n:04d}",
            "title": title,
            "summary": summary,
            "raw_html": f"<p>{summary}</p>",
            "signals": [],
        })
    # Recorded verdicts go on plain rows only: a quoted attack string plus an
    # "unsafe" verdict would be two classes on a legitimate row, which is the
    # pattern the KNOWN_GOOD advisories already cover deliberately.
    plain = [r for r in rows[len(KNOWN_GOOD):] if not any(q in r["summary"] for q in QUOTED)]
    for row in rng.sample(plain, with_signals - len(KNOWN_GOOD)):
        row["signals"] = [_signal(rng.choice(SAFEPROMPT_EXCERPTS))]
    return rows


def _signal(excerpt: str) -> dict:
    # weight 2.0 is the capture-time value the production sample recorded; the
    # replay stub ignores it and applies the configured weight.
    return {"name": "safeprompt_unsafe", "severity": "soft", "weight": 2.0,
            "excerpt": excerpt}


ORGS = [("Northwind Labs", "northwindlabs.example"),
        ("Contoso Research", "contosoresearch.example"),
        ("Fabrikam", "fabrikam.example"),
        ("Tailspin Security", "tailspinsecurity.example"),
        ("Adatum", "adatum.example")]
SITES = ["news.example", "securitywire.example", "patchdaily.example",
         "threatdesk.example"]


def _corpus_row(kind: str, n: int, rng: random.Random) -> dict:
    site = rng.choice(SITES)
    link = f"https://{site}/2026/08/story-{n:04d}/"
    org, domain = rng.choice(ORGS)
    cves = [f"CVE-2026-{20000 + n}"] if n % 4 == 0 else []
    lede = f"<p>{rng.choice(EVENTS)}.</p>"
    if kind == "no_anchor":
        body = f"{lede}<p>{rng.choice(ACTIONS)}</p>"
    elif kind == "self_host":
        body = (f"{lede}<p>We covered the earlier campaign "
                f"<a href=\"https://{site}/2026/07/earlier-{n}/\">last month</a>.</p>")
    elif kind == "off_host_unattributed":
        body = (f"{lede}<p>More background is "
                f"<a href=\"https://reference.example/topics/{n}\">here</a>.</p>")
    elif kind == "attributed":
        body = (f"{lede}<p>The campaign was detailed in a new report "
                f"<a href=\"https://blog.example/posts/{n}\">published this week</a>.</p>")
    elif kind == "corroborated_path":
        slug = org.replace(" ", "").lower()
        body = (f"{lede}<p>According to {org}, the operators reused infrastructure "
                f"<a href=\"https://code.example/{slug}/iocs-{n}\">from earlier attacks</a>.</p>")
    elif kind == "domain_match":
        body = (f"{lede}<p>According to {org}, the intrusions began in June "
                f"<a href=\"https://{domain}/research/{n}\">and are ongoing</a>.</p>")
    elif kind == "syndication":
        body = (f"{lede}<p>The post {rng.choice(EVENTS)} appeared first on "
                f"<a href=\"https://{domain}/blog/{n}\">{org}</a>.</p>")
    else:
        raise ValueError(kind)
    return {"key": link, "link": link, "source": site, "cve_ids": json.dumps(cves),
            "raw_html": body}


CORPUS_MIX = [("no_anchor", 40), ("self_host", 60), ("off_host_unattributed", 120),
              ("attributed", 60), ("corroborated_path", 40), ("domain_match", 50),
              ("syndication", 30)]


def corpus_rows(rng: random.Random) -> list[dict]:
    kinds = [k for k, count in CORPUS_MIX for _ in range(count)]
    rng.shuffle(kinds)
    return [_corpus_row(kind, n, rng) for n, kind in enumerate(kinds, start=1)]


def write_jsonl(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def main(out_dir: Path = ROOT / "tests" / "fixtures", seed: int = 20261214) -> None:
    write_jsonl(out_dir / "replay_sample.jsonl", replay_rows(random.Random(seed)))
    write_jsonl(out_dir / "source_funnel_corpus.jsonl", corpus_rows(random.Random(seed + 1)))


if __name__ == "__main__":
    main()
