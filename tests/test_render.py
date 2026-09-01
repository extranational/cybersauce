"""Standardized story block rendering (spec §6) and placeholder stripping."""
from cybersauce.pipeline import render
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
    assert lines[5] == ("📄 <https://forums.ivanti.com/adv|Source: forums.ivanti.com>"
                        " · 📎 <https://www.bleepingcomputer.com/a|Coverage: bleepingcomputer.com>"
                        " · 👁 via <https://corp.test/story|@vxunderground>,"
                        " <https://other.test/2|r/blueteamsec> (+1)")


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
    assert "📄" not in block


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


# --- untrusted-content sanitization: mrkdwn escaping + http(s) allowlist ----

def test_escape_mrkdwn():
    from cybersauce.pipeline.render import escape_mrkdwn
    assert escape_mrkdwn("a < b & c > d") == "a &lt; b &amp; c &gt; d"
    assert escape_mrkdwn("<!channel>") == "&lt;!channel&gt;"


def test_safe_url():
    from cybersauce.pipeline.render import safe_url
    assert safe_url("https://a.test/x") == "https://a.test/x"
    assert safe_url("http://a.test") == "http://a.test"
    for bad in (None, "", "  ", "javascript:alert(1)", "data:text/html,x",
                "ftp://a.test/x", "notaurl", "//a.test/x", "httpanything://a.test",
                "https://a.test/x y", "https://a.test/x|y", "https://a.test/<x>"):
        assert safe_url(bad) is None, bad


def test_story_block_escapes_untrusted_text():
    row = {"key": "k1",
           "title": "RCE in Thing <!channel> <https://evil.test|patch>",
           "link": "https://corp.test/story",
           "summary": "line one\nline two & more",
           "raw_html": "", "source": "Feed"}
    block = story_block(_cluster(rows=[row], keys=["k1"]), None)
    assert "<!channel>" not in block
    assert "&lt;!channel&gt;" in block
    assert "&lt;https://evil.test|patch&gt;" in block
    lines = block.split("\n")
    # summary newlines collapse into a single body line
    assert lines[1] == "line one line two &amp; more"
    assert "<https://corp.test/story|Coverage: corp.test>" in block


def test_story_block_drops_non_http_links():
    row = {"key": "k1", "title": "t", "link": "javascript:alert(1)",
           "summary": "s", "raw_html": "", "source": "Feed"}
    block = story_block(_cluster(rows=[row], keys=["k1"]), None)
    assert "Coverage:" not in block
    assert "javascript:" not in block
    assert "👁 via Feed" in block


def test_story_block_enriched_bad_urls_fall_back_or_drop():
    e = Enrichment(headline="h", tldr="s", bullets=[],
                   best_coverage_url="data:text/html,<script>alert(1)</script>",
                   original_source_url="javascript:x")
    block = story_block(_cluster(), e)
    assert "<https://corp.test/story|Coverage: corp.test>" in block
    assert "📄" not in block
    assert "javascript:" not in block and "data:text" not in block


def test_via_line_links_seed_source():
    row = {"key": "k1", "title": "t",
           "link": "https://securityboulevard.com/2026/08/x",
           "summary": "s", "raw_html": "", "source": "securityboulevard.com"}
    line = render.via_line(_cluster(rows=[row], keys=["k1"]))
    assert line == ("👁 via <https://securityboulevard.com/2026/08/x"
                    "|securityboulevard.com>")


def test_via_line_linkless_source_is_plain_text():
    row = {"key": "k1", "title": "t", "link": "",
           "summary": "s", "raw_html": "", "source": "securityboulevard.com"}
    line = render.via_line(_cluster(rows=[row], keys=["k1"]))
    assert line == "👁 via securityboulevard.com"
    assert "<" not in line


def test_via_line_links_both_shown_sources_and_keeps_overflow():
    r1 = {"key": "k1", "title": "t", "link": "https://a.test/1",
          "summary": "s", "raw_html": "", "source": "AAA"}
    r2 = dict(r1, key="k2", source="BBB", link="https://b.test/2")
    r3 = dict(r1, key="k3", source="CCC", link="https://c.test/3")
    line = render.via_line(_cluster(rows=[r1, r2, r3], keys=["k1", "k2", "k3"]))
    assert line == "👁 via <https://a.test/1|AAA>, <https://b.test/2|BBB> (+1)"


def test_via_line_uses_first_linked_row_per_source():
    """A source's first row may be linkless; the first row that carries a
    link supplies the stable target."""
    r1 = {"key": "k1", "title": "t", "link": "",
          "summary": "s", "raw_html": "", "source": "Feed"}
    r2 = dict(r1, key="k2", link="https://feed.test/real")
    line = render.via_line(_cluster(rows=[r1, r2], keys=["k1", "k2"]))
    assert line == "👁 via <https://feed.test/real|Feed> (+1)"


def test_one_liner_escapes_label_and_drops_bad_link():
    row = {"key": "k1", "title": "t", "link": "javascript:x",
           "summary": "s", "raw_html": "", "source": "Feed"}
    line = one_liner(_cluster(rows=[row], keys=["k1"], impact=5, label="evil <!here>"))
    assert "<!here>" not in line
    assert "&lt;!here&gt;" in line
    assert line.endswith("— Feed")


def test_sanitize_links_keeps_legit_links():
    from cybersauce.pipeline.render import sanitize_links
    text = ("🔥 9 | *Headline*\n"
            "📎 <https://a.test/x|Coverage: a.test> · 👁 via Feed\n"
            "bare autolink <https://b.test/y> and `code`")
    assert sanitize_links(text) == text


def test_sanitize_links_neutralizes_injected_tokens():
    from cybersauce.pipeline.render import sanitize_links
    assert sanitize_links("ping <!channel> now") == "ping  now"
    assert sanitize_links("<@U123ABC>") == ""
    assert sanitize_links("<javascript:alert(1)|click here>") == "click here"
    assert sanitize_links("<ftp://a.test/x|dl>") == "dl"
    # already-escaped text has no angle brackets to match — untouched
    assert sanitize_links("&lt;!channel&gt;") == "&lt;!channel&gt;"


def test_story_block_leads_with_source_when_present():
    from cybersauce.pipeline.enrich import Enrichment
    row = {"key": "k", "title": "t", "link": "https://outlet.test/story",
           "summary": "s", "raw_html": "", "source": "Outlet"}
    cluster = Cluster(label="story", impact=9, kind="breach", cve_ids=[],
                      keys=["k"], rows=[row])
    enrichment = Enrichment(headline="Headline", tldr="What happened.", bullets=["b"],
                            best_coverage_url="https://outlet.test/story",
                            original_source_url="https://vendor.test/advisory")
    block = render.story_block(cluster, enrichment)
    links = block.splitlines()[-1]
    assert links.index("📄") < links.index("📎"), "source must precede coverage"
    assert "Source: vendor.test" in links
    assert "Coverage: outlet.test" in links


def test_story_block_coverage_only_when_no_source():
    from cybersauce.pipeline.enrich import Enrichment
    row = {"key": "k", "title": "t", "link": "https://outlet.test/story",
           "summary": "s", "raw_html": "", "source": "Outlet"}
    cluster = Cluster(label="story", impact=9, kind="breach", cve_ids=[],
                      keys=["k"], rows=[row])
    enrichment = Enrichment(headline="Headline", tldr="What happened.", bullets=["b"],
                            best_coverage_url="https://outlet.test/story",
                            original_source_url=None)
    links = render.story_block(cluster, enrichment).splitlines()[-1]
    assert "📄" not in links
    assert "Coverage: outlet.test" in links


def test_best_row_prefers_row_with_a_link():
    rows = [
        {"key": "a", "title": "no link", "link": "", "summary": "", "raw_html": "",
         "source": "Aggregator"},
        {"key": "b", "title": "has link", "link": "https://outlet.test/story",
         "summary": "", "raw_html": "", "source": "Outlet"},
    ]
    cluster = Cluster(label="s", impact=9, kind="breach", cve_ids=[],
                      keys=["a", "b"], rows=rows)
    assert render._best_row(cluster)["key"] == "b"


def test_best_row_falls_back_to_first_row():
    rows = [
        {"key": "a", "title": "first", "link": "https://a.test/1", "summary": "",
         "raw_html": "", "source": "A"},
        {"key": "b", "title": "second", "link": "https://b.test/2", "summary": "",
         "raw_html": "", "source": "B"},
    ]
    cluster = Cluster(label="s", impact=9, kind="breach", cve_ids=[],
                      keys=["a", "b"], rows=rows)
    assert render._best_row(cluster)["key"] == "a"


def test_source_backfill_line_format():
    line = render.source_backfill_line("WP2Shell exploited", "https://vendor.test/adv")
    assert line == "📄 Source for *WP2Shell exploited* — <https://vendor.test/adv|vendor.test>"


def test_source_backfill_line_escapes_headline():
    line = render.source_backfill_line("A <b> & C", "https://vendor.test/adv")
    assert "&lt;b&gt;" in line and "&amp;" in line


def test_source_backfill_line_drops_unsafe_url():
    assert render.source_backfill_line("Story", "javascript:alert(1)") == ""


# --- version ranges as words ----------------------------------------------
# CVE descriptions carry 562 comparisons across the corpus ("marimo < 0.23.15",
# "Siemens <=V35.015"). Rendering the operator as a word says the same thing,
# reads better, and keeps '<' out of the MDX conversion entirely.

def test_version_range_lt_becomes_before():
    assert render.normalize_version_ranges("marimo < 0.23.15 is affected") == (
        "marimo before 0.23.15 is affected")


def test_version_range_lte_becomes_through():
    assert render.normalize_version_ranges("Siemens <=V35.015") == (
        "Siemens through V35.015")


def test_version_range_handles_missing_space():
    assert render.normalize_version_ranges("Edgenius versions <3.2.4.1") == (
        "Edgenius versions before 3.2.4.1")


def test_version_range_leaves_tags_alone():
    """The 3 non-version cases in the corpus must keep their '<' so the
    mrkdwn escape (and the MDX escape downstream) still sees them."""
    for text in ("<script>alert(1)</script>", "a <Link> component", "<redacted>"):
        assert render.normalize_version_ranges(text) == text


def test_version_range_leaves_mrkdwn_tokens_alone():
    for text in ("<!channel>", "<https://evil.test|click>"):
        assert render.normalize_version_ranges(text) == text


def test_story_block_renders_version_range_as_words():
    row = {"key": "k", "title": "t", "link": "https://outlet.test/a",
           "summary": "", "raw_html": "", "source": "Feed"}
    cluster = Cluster(label="s", impact=9, kind="cve", cve_ids=[], keys=["k"], rows=[row])
    e = Enrichment(headline="marimo < 0.23.15 leaks API keys", tldr="Affects marimo < 0.23.15.",
                   bullets=["Update to <=0.23.16"], best_coverage_url=None,
                   original_source_url=None)
    block = render.story_block(cluster, e)
    assert "marimo before 0.23.15 leaks API keys" in block
    assert "Affects marimo before 0.23.15." in block
    assert "Update to through 0.23.16" in block or "through 0.23.16" in block
    assert "&lt;" not in block


def test_best_row_prefers_the_row_whose_article_yielded_the_source():
    """[SP P4, SF "Intra-run best-of"] 'Prefer the row whose article yielded an
    attributed source, tie-break by earliest.'"""
    rows = [
        {"key": "a", "title": "first", "link": "https://a.test/1", "summary": "",
         "raw_html": "", "source": "A"},
        {"key": "b", "title": "second", "link": "https://b.test/2", "summary": "",
         "raw_html": "", "source": "B"},
    ]
    cluster = Cluster(label="s", impact=9, kind="breach", cve_ids=[],
                      keys=["a", "b"], rows=rows)
    e = Enrichment(headline="h", tldr="t", bullets=[], best_coverage_url=None,
                   original_source_url="https://vendor.test/adv",
                   source_attributed_by="https://b.test/2")
    assert render._best_row(cluster, e)["key"] == "b"


def test_best_row_ignores_an_attribution_no_row_carries():
    """A source attributed by a search result, not by any of our rows: fall
    through to the ordinary rule rather than returning nothing."""
    rows = [
        {"key": "a", "title": "first", "link": "https://a.test/1", "summary": "",
         "raw_html": "", "source": "A"},
    ]
    cluster = Cluster(label="s", impact=9, kind="breach", cve_ids=[],
                      keys=["a"], rows=rows)
    e = Enrichment(headline="h", tldr="t", bullets=[], best_coverage_url=None,
                   original_source_url="https://vendor.test/adv",
                   source_attributed_by="https://elsewhere.test/x")
    assert render._best_row(cluster, e)["key"] == "a"


def test_best_row_without_enrichment_is_unchanged():
    """one_liner has no enrichment in hand; the default must keep today's rule."""
    rows = [
        {"key": "a", "title": "no link", "link": "", "summary": "", "raw_html": "",
         "source": "Aggregator"},
        {"key": "b", "title": "has link", "link": "https://outlet.test/story",
         "summary": "", "raw_html": "", "source": "Outlet"},
    ]
    cluster = Cluster(label="s", impact=9, kind="breach", cve_ids=[],
                      keys=["a", "b"], rows=rows)
    assert render._best_row(cluster)["key"] == "b"
    assert render._best_row(cluster, None)["key"] == "b"
