"""Standardized story block rendering (spec §6) and placeholder stripping."""
from cybersauce.pipeline.enrich import Enrichment
from cybersauce.pipeline.render import (
    one_liner, story_block, strip_placeholder_sections, tier_emoji,
)
from cybersauce.pipeline.triage import Cluster


def _cluster(**kw):
    row = {"key": "k1", "title": "Ivanti EPMM exploited", "link": "https://corp.test/story",
           "summary": "long summary text", "raw_html": "", "source": "@vxunderground"}
    row2 = dict(row, key="k2", source="r/blueteamsec", link="https://other.test/2")
    row3 = dict(row, key="k3", source="BleepingComputer", link="https://b.test/3")
    defaults = dict(label="ivanti-epmm", impact=9, kind="exploit-activity",
                    cve_ids=["CVE-2026-4427", "CVE-2026-4428"],
                    keys=["k1", "k2", "k3"], rows=[row, row2, row3])
    return Cluster(**{**defaults, **kw})


def test_tier_emoji():
    assert tier_emoji(9) == "🔥" and tier_emoji(7) == "🚨"
    assert tier_emoji(5) == "⚠️" and tier_emoji(4) == "📌"


def test_story_block_enriched_exact_format():
    e = Enrichment(headline="Ivanti EPMM zero-days chained in the wild",
                   tldr="Ivanti EPMM zero-days are being chained in the wild.",
                   bullets=["enterprise EPMM deployments",
                            "unauthenticated remote code execution",
                            "chained auth-bypass and RCE flaws"],
                   best_coverage_url="https://www.bleepingcomputer.com/a",
                   original_source_url="https://forums.ivanti.com/adv")
    block = story_block(_cluster(), e)
    lines = block.split("\n")
    assert lines[0] == "🔥 9 | *Ivanti EPMM zero-days chained in the wild* `CVE-2026-4427` `CVE-2026-4428`"
    assert lines[1] == "Ivanti EPMM zero-days are being chained in the wild."
    assert lines[2] == "• enterprise EPMM deployments"
    assert lines[3] == "• unauthenticated remote code execution"
    assert lines[4] == "• chained auth-bypass and RCE flaws"
    assert lines[5] == ("📎 <https://www.bleepingcomputer.com/a|Coverage: bleepingcomputer.com>"
                        " · 📄 <https://forums.ivanti.com/adv|Original: forums.ivanti.com>"
                        " · 👁 via @vxunderground, r/blueteamsec (+1)")


def test_story_block_update_prefix():
    e = Enrichment(headline="h", tldr="s", bullets=[],
                   best_coverage_url=None, original_source_url=None)
    block = story_block(_cluster(is_update=True, update_reason="exploitation began"), e)
    assert block.startswith("↑ UPDATE | 🔥 9 | *h*")


def test_story_block_fallback_uses_corpus_link():
    block = story_block(_cluster(), None)
    lines = block.split("\n")
    assert "*Ivanti EPMM exploited*" in lines[0]
    assert "<https://corp.test/story|Coverage: corp.test>" in lines[2]
    assert "Original:" not in block


def test_one_liner():
    line = one_liner(_cluster(impact=5))
    assert line == "• *ivanti-epmm* (5) `CVE-2026-4427` — <https://corp.test/story|@vxunderground>"


def test_strip_placeholder_sections():
    report = ("🔐 *CyberSauce Intel — now*\n"
              "🚨 *ACTIVE EXPLOITATION*\nreal content line\n"
              "📰 *UNDER-REPORTED*\nNo significant under-reported items this cycle.\n")
    out = strip_placeholder_sections(report)
    assert "real content line" in out
    assert "UNDER-REPORTED" not in out


def test_strip_placeholder_all_empty_returns_empty():
    report = ("🔐 *CyberSauce Intel — now*\n"
              "📰 *UNDER-REPORTED*\nNothing to report.\n")
    assert strip_placeholder_sections(report) == ""


def test_strip_placeholder_drops_none_sentinel_section():
    report = ("🔐 *CyberSauce Intel — now*\n"
              "🚨 *ACTIVE EXPLOITATION*\nreal content line\n"
              "🔓 *CVEs & KEV*\n(none)\n")
    out = strip_placeholder_sections(report)
    assert "real content line" in out
    assert "CVEs & KEV" not in out and "(none)" not in out


def test_strip_section_tags_removes_standalone_and_inline():
    from cybersauce.pipeline.render import strip_section_tags
    text = ("🚨 *ACTIVE EXPLOITATION*\n"
            "[section: ACTIVE EXPLOITATION]\n"
            "🔥 9 | *Headline*\n"
            "📰 *UNDER-REPORTED*\n"
            "[section: UNDER-REPORTED] • *story* (6) — <https://x.test/a|Feed>\n")
    out = strip_section_tags(text)
    assert "[section:" not in out
    assert "🔥 9 | *Headline*" in out
    assert "• *story* (6) — <https://x.test/a|Feed>" in out
    # standalone tag line removed entirely, not left blank
    assert "\n\n🔥" not in out


def test_section_tag_mapping():
    from cybersauce.pipeline.render import section_tag
    assert section_tag("exploit-activity", False) == "[section: ACTIVE EXPLOITATION]"
    assert section_tag("breach", False) == "[section: BREACHES & INCIDENTS]"
    assert section_tag("research", True) == "[section: UNDER-REPORTED]"
    assert section_tag("advisory", False) == "[section: ADVISORIES]"
