"""Regression coverage for the one-time Slack history exporter."""

import importlib.util
import sys
from pathlib import Path

import yaml

SCRIPT = Path(__file__).parents[1] / "scripts" / "export_slack_history.py"
SPEC = importlib.util.spec_from_file_location("export_slack_history", SCRIPT)
assert SPEC and SPEC.loader
exporter = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = exporter
SPEC.loader.exec_module(exporter)


def _frontmatter(content: str) -> dict:
    _, frontmatter, _ = content.split("---", 2)
    return yaml.safe_load(frontmatter)


def test_current_section_headers_map_to_categories():
    expected = {
        "## 🚨 ACTIVE EXPLOITATION": "Active Exploits & Incidents",
        "## 💥 BREACHES & INCIDENTS": "Active Exploits & Incidents",
        "## 🔓 CVEs & KEV": "Vulnerabilities & CVEs",
        "## 🕵️ RESEARCH & DEEP DIVES": "Threat Research & Deep Dives",
        "## 📋 ADVISORIES": "Vendor Bulletins & Advisories",
        "## 📰 UNDER-REPORTED": "Lesser-Known / Under-Reported",
    }

    for heading, category in expected.items():
        section = exporter.section_name_from_heading(heading)
        assert exporter.CATEGORY_MAP[section] == category


def test_parse_items_extracts_and_ranks_current_story_blocks():
    body = """\
## 🚨 ACTIVE EXPLOITATION
⚠️ 6 | **Lower-ranked story**
The lower-ranked summary.
📎 [Coverage: coverage.test](https://coverage.test/lower) · 👁 via Feed

## 🔓 CVEs & KEV
- [CVE-2026-1234](https://nvd.test/CVE-2026-1234) — CVSS 9.8 — detail

## 🕵️ RESEARCH & DEEP DIVES
🔥 9 | **Top-ranked story** `CVE-2026-9999`
The top-ranked summary.
- A supporting detail that must not become the summary.
📄 [Source: source.test](https://source.test/top) · 📎 [Coverage: coverage.test](https://coverage.test/top)
"""

    assert exporter.parse_items(body) == [
        {
            "title": "Top-ranked story",
            "url": "https://source.test/top",
            "summary": "The top-ranked summary.",
            "category": "Threat Research & Deep Dives",
        },
        {
            "title": "Lower-ranked story",
            "url": "https://coverage.test/lower",
            "summary": "The lower-ranked summary.",
            "category": "Active Exploits & Incidents",
        },
    ]


def test_render_mdx_uses_top_ranked_story_category():
    report = exporter.Report(
        ts=1_786_624_800,
        chunks=[
            ":closed_lock_with_key: *CyberSauce Intel — now*\n"
            ":rotating_light: *ACTIVE EXPLOITATION*\n"
            ":warning: 5 | *First section, lower impact*\n"
            "A lower-impact summary.\n"
            ":paperclip: <https://coverage.test/lower|Coverage: coverage.test>\n\n"
            ":sleuth_or_spy: *RESEARCH &amp; DEEP DIVES*\n"
            ":fire: 9 | *Research story wins*\n"
            "The research summary.\n"
            ":page_facing_up: <https://source.test/research|Source: source.test>"
        ],
    )

    _, content = exporter.render_mdx(report)
    frontmatter = _frontmatter(content)

    assert frontmatter["title"] == "Research story wins"
    assert frontmatter["top_category"] == "Threat Research & Deep Dives"
    assert [story["title"] for story in frontmatter["top_stories"]] == [
        "Research story wins",
        "First section, lower impact",
    ]
    assert frontmatter["top_stories"][0]["url"] == "https://source.test/research"


def test_parse_items_keeps_legacy_linked_list_fallback():
    body = """\
## 🚨 ACTIVE EXPLOITS & INCIDENTS
- [Legacy story](https://legacy.test/story)
Legacy summary.
"""

    assert exporter.parse_items(body) == [
        {
            "title": "Legacy story",
            "url": "https://legacy.test/story",
            "summary": "Legacy summary.",
            "category": "Active Exploits & Incidents",
        }
    ]


# --- CVE-only digests: no story block, so the title and top_stories come from
# the bare CVE roundup lines, ranked by CVSS. ---------------------------------

def _msg(text, ts="1755000000.000000"):
    return {"ts": ts, "text": text}


# Header, monitoring line, one section, bare roundup lines (no bullet). '&'
# arrives Slack-escaped as '&amp;'.
CVE_ONLY = (
    ":closed_lock_with_key: *CyberSauce Intel — August 22, 2026 — 2:22 AM PDT*\n"
    "_Monitoring 76 sources_\n"
    "\n"
    ":unlock: *CVEs &amp; KEV*\n"
    "<https://nvd.nist.gov/vuln/detail/CVE-2026-62283|CVE-2026-62283> — CVSS 9.9 — "
    "Nezha Monitoring Critical Session Hijacking &amp; RCE\n"
    "<https://nvd.nist.gov/vuln/detail/CVE-2026-12710|CVE-2026-12710> — CVSS 9.3 — "
    "Missing Authorization in Application Integration\n"
)


def test_cve_only_digest_titles_from_highest_cvss():
    [report] = exporter.group_reports([_msg(CVE_ONLY)])
    _filename, content = exporter.render_mdx(report)
    frontmatter = _frontmatter(content)
    assert frontmatter["title"] == "Nezha Monitoring Critical Session Hijacking & RCE"
    assert frontmatter["top_category"] == "Vulnerabilities & CVEs"
    assert "CyberSauce Digest —" not in content  # never the generic date fallback


def test_cve_only_digest_top_stories_ranked_by_cvss():
    [report] = exporter.group_reports([_msg(CVE_ONLY)])
    _filename, content = exporter.render_mdx(report)
    frontmatter = _frontmatter(content)
    assert [s["title"] for s in frontmatter["top_stories"]] == [
        "Nezha Monitoring Critical Session Hijacking & RCE",
        "Missing Authorization in Application Integration",
    ]
    assert frontmatter["top_stories"][0]["url"] == (
        "https://nvd.nist.gov/vuln/detail/CVE-2026-62283"
    )


def test_linkless_but_listable_cve_digest_is_kept():
    # A roundup CVE with no link renders in code form (`CVE-…`); the digest is
    # still reconstructable because the ids and scores are present.
    text = (
        ":closed_lock_with_key: *CyberSauce Intel — August 22, 2026 — 3 AM*\n"
        "_Monitoring 76 sources_\n"
        "\n"
        ":unlock: *CVEs &amp; KEV*\n"
        "`CVE-2026-9999` — CVSS 8.0 — Unauthenticated file read\n"
    )
    kept = exporter.group_reports([_msg(text)])
    assert len(kept) == 1
    _filename, content = exporter.render_mdx(kept[0])
    assert _frontmatter(content)["title"] == "Unauthenticated file read"


def test_collapsed_rollup_digest_without_ids_is_dropped():
    # The legacy failure: >15 CVEs collapsed to a per-vendor count with no ids
    # and no links. Nothing to reconstruct — must not emit a junk file.
    text = (
        ":closed_lock_with_key: *CyberSauce Intel — August 22, 2026 — 6 AM*\n"
        "_Monitoring 76 sources_\n"
        "\n"
        ":unlock: *CVEs &amp; KEV*\n"
        "*Other*: 16 CVEs (worst 9.3)\n"
    )
    assert exporter.group_reports([_msg(text)]) == []


def test_story_digest_still_titles_from_story_block():
    # Regression: a digest with a ranked story block is unchanged by the CVE
    # path — the title comes from the story, not a CVE.
    text = (
        ":closed_lock_with_key: *CyberSauce Intel — August 22, 2026 — 9 AM*\n"
        "_Monitoring 76 sources_\n"
        "\n"
        ":rotating_light: *ACTIVE EXPLOITATION*\n"
        ":fire: 9 | *Critical RCE in WidgetServer under active exploitation*\n"
        "A widely-deployed server is being exploited.\n"
        ":page_facing_up: <https://vendor.example.com/advisory|Source: vendor>\n"
        "\n"
        ":unlock: *CVEs &amp; KEV*\n"
        "<https://nvd.nist.gov/vuln/detail/CVE-2026-0001|CVE-2026-0001> — CVSS 7.1 — Minor issue\n"
    )
    [report] = exporter.group_reports([_msg(text)])
    _filename, content = exporter.render_mdx(report)
    assert _frontmatter(content)["title"] == (
        "Critical RCE in WidgetServer under active exploitation"
    )
