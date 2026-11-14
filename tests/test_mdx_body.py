"""Deterministic Slack-report -> MDX body conversion. Pure: no LLM, no git."""
import pytest

from cybersauce.pipeline import cve, mdx, mdx_body


def test_section_header_becomes_h2_with_emoji():
    report = "🔓 *CVEs & KEV*\n`CVE-2026-1` — CVSS 9.9 — bad bug"
    out = mdx_body.render_body(report)
    assert "## 🔓 CVEs & KEV" in out


def test_drops_digest_header_and_monitoring_lines():
    report = (
        "🔐 *CyberSauce Intel — Aug 15, 2026 — 8:00 AM PDT*\n"
        "_Monitoring 60 sources_\n"
        "\n"
        "🔓 *CVEs & KEV*\n"
        "`CVE-2026-1` — CVSS 9.9 — bad bug"
    )
    out = mdx_body.render_body(report)
    assert "CyberSauce Intel" not in out
    assert "Monitoring" not in out


def test_roundup_line_link_token_converted_and_listed():
    report = (
        "🔓 *CVEs & KEV*\n"
        "<https://cve.example.com/CVE-2026-1|CVE-2026-1> — Acme Widget — CVSS 9.9 — heap overflow [KEV]"
    )
    out = mdx_body.render_body(report)
    assert "- [CVE-2026-1](https://cve.example.com/CVE-2026-1) — Acme Widget — CVSS 9.9 — heap overflow [KEV]" in out


def test_rolled_up_vendor_line_bold_converted():
    report = "🔓 *CVEs & KEV*\n*Acme*: 5 CVEs (worst 9.8, 2 in KEV)"
    out = mdx_body.render_body(report)
    assert "- **Acme**: 5 CVEs (worst 9.8, 2 in KEV)" in out


def test_body_lt_from_entity_is_mdx_escaped():
    # escape_mrkdwn rendered "<" as "&lt;" in the report; MDX needs "\<".
    report = "🔓 *CVEs & KEV*\n`CVE-2026-2` — CVSS 7.1 — affects marimo &lt; 0.23.15"
    out = mdx_body.render_body(report)
    assert r"marimo \< 0.23.15" in out


def test_convert_inline_bold_and_link():
    assert mdx_body._convert_inline("*Acme* <https://x.example/a|site>") == "**Acme** [site](https://x.example/a)"


def test_one_liner_drops_score_and_reformats():
    report = "📋 *ADVISORIES*\n• *Acme patches auth bypass* (6) — <https://acme.example/adv|Acme>"
    out = mdx_body.render_body(report)
    assert "- **Acme patches auth bypass** — [Acme](https://acme.example/adv)" in out
    assert "(6)" not in out


def test_one_liner_with_cve_code_drops_code_and_score():
    report = "📋 *ADVISORIES*\n• *Foo bug* (5) `CVE-2026-9` — <https://foo.example/x|Foo Feed>"
    out = mdx_body.render_body(report)
    assert "- **Foo bug** — [Foo Feed](https://foo.example/x)" in out


def test_one_liner_without_link_keeps_plain_source():
    report = "📋 *ADVISORIES*\n• *Bare item* (4) — Some Source"
    out = mdx_body.render_body(report)
    assert "- **Bare item** — Some Source" in out


def test_source_backfill_line_via_generic_path():
    report = "📋 *ADVISORIES*\n📄 Source for *Earlier story* — <https://vendor.example/doc|vendor.example>"
    out = mdx_body.render_body(report)
    assert "- 📄 Source for **Earlier story** — [vendor.example](https://vendor.example/doc)" in out


ENRICHED_BLOCK = (
    "🔓 *CVEs & KEV*\n"
    "🔥 9 | *Critical RCE in WidgetServer* `CVE-2026-1234`\n"
    "CVE-2026-1234 (CVSS 9.8) allows unauthenticated RCE. Patch now.\n"
    "• Who: internet-exposed deployments\n"
    "• How: crafted request, no auth\n"
    "📄 <https://vendor.example/adv|Source: vendor.example> · 📎 <https://news.example/x|Coverage: news.example> · 👁 via Feed A, Feed B"
)


def test_story_block_headline_links_to_source_url():
    out = mdx_body.render_body(ENRICHED_BLOCK)
    assert "- [Critical RCE in WidgetServer](https://vendor.example/adv) `CVE-2026-1234`" in out


def test_story_block_tldr_and_bullets():
    out = mdx_body.render_body(ENRICHED_BLOCK)
    assert "CVE-2026-1234 (CVSS 9.8) allows unauthenticated RCE. Patch now." in out
    assert "  - Who: internet-exposed deployments" in out
    assert "  - How: crafted request, no auth" in out


def test_story_block_links_line_converted():
    out = mdx_body.render_body(ENRICHED_BLOCK)
    assert "📄 [Source: vendor.example](https://vendor.example/adv) · 📎 [Coverage: news.example](https://news.example/x) · 👁 via Feed A, Feed B" in out


def test_story_block_falls_back_to_coverage_when_no_source():
    report = (
        "🚨 *ACTIVE EXPLOITATION*\n"
        "🚨 7 | *Only coverage here*\n"
        "A summary sentence.\n"
        "📎 <https://news.example/y|Coverage: news.example> · 👁 via Feed C"
    )
    out = mdx_body.render_body(report)
    assert "- [Only coverage here](https://news.example/y)" in out


def test_story_block_bold_unlinked_when_no_urls():
    report = (
        "🚨 *ACTIVE EXPLOITATION*\n"
        "⚠️ 5 | *No links at all*\n"
        "A summary sentence.\n"
        "👁 via Feed D"
    )
    out = mdx_body.render_body(report)
    assert "- **No links at all**" in out


def test_story_block_with_empty_summary_keeps_link_and_no_orphan_line():
    # Non-enriched render.story_block emits an internal blank line when the
    # source row has an empty summary; the converter must still link the
    # headline and must not orphan the links line as its own list item.
    report = (
        "🚨 *ACTIVE EXPLOITATION*\n"
        "🔥 9 | *Headline with a real coverage link*\n"
        "\n"
        "📎 <https://news.example/x|Coverage: news.example> · 👁 via Feed A"
    )
    out = mdx_body.render_body(report)
    assert "- [Headline with a real coverage link](https://news.example/x)" in out
    # the links line stays attached, NOT emitted as its own "- 📎 ..." item
    assert "- 📎" not in out
    assert "📎 [Coverage: news.example](https://news.example/x) · 👁 via Feed A" in out


def test_story_block_update_prefix_kept():
    report = (
        "🚨 *ACTIVE EXPLOITATION*\n"
        "↑ UPDATE | 🚨 8 | *Situation evolves*\n"
        "New detail emerged.\n"
        "📄 <https://vendor.example/u|Source: vendor.example> · 👁 via Feed E"
    )
    out = mdx_body.render_body(report)
    assert "- UPDATE: [Situation evolves](https://vendor.example/u)" in out


def test_long_roundup_renders_every_cve_no_truncation():
    """The 2026-08-15 bug: a long roundup overran the LLM token cap and the
    body truncated mid-URL. The deterministic converter must emit every CVE."""
    entries = [
        cve.CveInfo(
            cve_id=f"CVE-2026-730{n:02d}", cvss=9.4, kev=False,
            vendor="SiYuan", product="", title="stored XSS",
            link=f"https://cve.example.com/CVE-2026-730{n:02d}",
        )
        for n in range(16)
    ]
    roundup = cve.build_roundup(entries)  # every CVE listed, no rollup
    report = "🔓 *CVEs & KEV*\n" + roundup
    out = mdx_body.render_body(report)
    for n in range(16):
        assert f"CVE-2026-730{n:02d}" in out


def test_round_trip_body_passes_validate():
    """A body built from real render primitives, wrapped in stub frontmatter,
    must pass the unchanged validate()."""
    date = "2026-08-15T15:00:00Z"
    entries = [cve.CveInfo(
        cve_id="CVE-2026-0001", cvss=9.9, kev=True, vendor="Acme", product="Widget",
        title="heap overflow", link="https://cve.example.com/CVE-2026-0001")]
    report = "🔓 *CVEs & KEV*\n" + cve.build_roundup(entries)
    body = mdx_body.render_body(report)
    front = (
        "---\n"
        'title: "Acme Widget heap overflow"\n'
        'excerpt: "A CVSS 9.9 heap overflow in Acme Widget headlines this run."\n'
        f'date: "{date}"\n'
        'top_category: "Vulnerabilities & CVEs"\n'
        "---"
    )
    mdx.validate(front + "\n\n" + body, date, report)  # must not raise


# Regression: the assembly LLM can drop the tier emoji from a story headline
# (seen in the 2026-11-13-2001 digest). The block must still render as a story
# (linked headline + nested bullets), not as flat generic "- • ..." items.
@pytest.mark.parametrize("emoji", ["", "🚨 ", "⚠️ ", "📌 ", "🚨️ "])
def test_story_block_renders_as_story_with_or_without_tier_emoji(emoji):
    block = (
        f"{emoji}7 | *Headline here*\n"
        "One-sentence TLDR.\n"
        "• bullet one\n"
        "• bullet two\n"
        "📎 <https://news.example/x|Coverage: news.example> · 👁 via Feed A"
    )
    out = mdx_body.render_body("🚨 *ACTIVE EXPLOITATION*\n" + block)
    assert "- [Headline here](https://news.example/x)" in out
    assert "  - bullet one" in out
    assert "  - bullet two" in out
    assert "- •" not in out
    assert "7 | **" not in out


def test_emojiless_update_block_keeps_update_prefix():
    block = (
        "↑ UPDATE | 8 | *Follow-up story*\nTLDR.\n• b\n"
        "📎 <https://news.example/x|Coverage: news.example> · 👁 via Feed A"
    )
    out = mdx_body.render_body("🚨 *ACTIVE EXPLOITATION*\n" + block)
    assert "- UPDATE: [Follow-up story](https://news.example/x)" in out
