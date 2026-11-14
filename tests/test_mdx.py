"""MDX generation output validation: frontmatter schema, anti-fabrication,
body rules. Pure — no LLM, no git."""
import json
import re
from datetime import datetime, timezone

import pytest

from cybersauce.pipeline import mdx
from cybersauce.pipeline.synthesize import EmptyResponseError

from conftest import make_config

DATE = "2026-07-14T15:00:00Z"

# The Slack report the MDX is derived from; validation only trusts URLs found here.
SOURCE_REPORT = """\
🔐 *CyberSauce Intel — July 14, 2026 — 8:00 AM PDT*
_Monitoring 60 sources_

🔓 *VULNERABILITIES & CVEs*
• <https://example.com/cve-2026-1234|Critical RCE in WidgetServer> `Feed A`
CVE-2026-1234 (CVSS 9.8) allows unauthenticated RCE. Patch now.

📰 *LESSER-KNOWN / UNDER-REPORTED*
• <https://example.com/quiet-story|Quiet supply chain story> `Feed B`
A dependency was backdoored.

_⏱ Next update in ~1 hour_
"""

GOOD_MDX = f"""\
---
title: "Critical RCE in WidgetServer"
excerpt: "A CVSS 9.8 unauthenticated RCE in WidgetServer headlines this run."
date: "{DATE}"
top_category: "Vulnerabilities & CVEs"
top_stories:
  - title: "Critical RCE in WidgetServer"
    url: "https://example.com/cve-2026-1234"
    summary: "CVE-2026-1234 allows unauthenticated remote code execution."
  - title: "Quiet supply chain story"
    summary: "A dependency was backdoored."
---

## 🔓 VULNERABILITIES & CVEs

- [Critical RCE in WidgetServer](https://example.com/cve-2026-1234) — Feed A
CVE-2026-1234 (CVSS 9.8) allows unauthenticated RCE. Patch now.

## 📰 LESSER-KNOWN / UNDER-REPORTED

- [Quiet supply chain story](https://example.com/quiet-story) — Feed B
A dependency was backdoored.
"""


def check(text=GOOD_MDX, date=DATE, source=SOURCE_REPORT):
    return mdx.validate(text, date, source)


def errors_of(text, date=DATE, source=SOURCE_REPORT) -> str:
    with pytest.raises(mdx.MdxValidationError) as exc:
        mdx.validate(text, date, source)
    return str(exc.value)


def swap(old, new):
    assert old in GOOD_MDX
    return GOOD_MDX.replace(old, new)


def test_good_mdx_passes_and_is_normalized():
    out = check()
    assert out.startswith("---\n")
    assert out.endswith("\n") and not out.endswith("\n\n")


def test_strip_fences_removes_wrapper():
    fenced = "```mdx\n" + GOOD_MDX + "```\n"
    assert mdx.strip_fences(fenced) == GOOD_MDX.strip()
    fenced_bare = "```\n" + GOOD_MDX + "\n```"
    assert mdx.strip_fences(fenced_bare) == GOOD_MDX.strip()
    assert mdx.strip_fences(GOOD_MDX) == GOOD_MDX.strip()


def test_missing_delimiters_rejected():
    assert "frontmatter" in errors_of("no frontmatter here")


def test_invalid_yaml_rejected():
    assert "YAML" in errors_of(swap('title: "Critical', 'title: ["Critical'))


def test_missing_required_fields_rejected():
    msg = errors_of(swap('excerpt: "A CVSS 9.8 unauthenticated RCE in WidgetServer headlines this run."\n', ""))
    assert "excerpt" in msg


def test_unknown_key_rejected():
    assert "author" in errors_of(swap("top_category:", "author: bot\ntop_category:"))


def test_title_too_long_rejected():
    long_title = "X" * 71
    assert "title" in errors_of(swap('title: "Critical RCE in WidgetServer"', f'title: "{long_title}"'))


def test_generic_title_rejected():
    assert "title" in errors_of(
        swap('title: "Critical RCE in WidgetServer"', 'title: "CyberSauce Intel — July 14"')
    )


def test_leading_digit_title_rejected():
    assert "title" in errors_of(
        swap('title: "Critical RCE in WidgetServer"', 'title: "2026-07-14 digest"')
    )


def test_excerpt_too_long_rejected():
    assert "excerpt" in errors_of(
        swap(
            'excerpt: "A CVSS 9.8 unauthenticated RCE in WidgetServer headlines this run."',
            f'excerpt: "{"y" * 161}"',
        )
    )


def test_unquoted_date_rejected():
    assert "quoted" in errors_of(swap(f'date: "{DATE}"', f"date: {DATE}"))


def test_wrong_date_rejected():
    assert "date" in errors_of(swap(f'date: "{DATE}"', 'date: "2026-01-01T00:00:00Z"'))


def test_near_miss_category_rejected():
    assert "top_category" in errors_of(
        swap('top_category: "Vulnerabilities & CVEs"', 'top_category: "Vulnerabilities and CVEs"')
    )


def test_top_story_missing_summary_rejected():
    assert "summary" in errors_of(
        swap('    summary: "A dependency was backdoored."\n---', "---")
    )


def test_fabricated_frontmatter_url_rejected():
    assert "url" in errors_of(
        swap(
            'url: "https://example.com/cve-2026-1234"',
            'url: "https://fabricated.example.com/story"',
        )
    )


def test_fabricated_body_url_rejected():
    assert "link" in errors_of(
        swap(
            "[Quiet supply chain story](https://example.com/quiet-story)",
            "[Quiet supply chain story](https://made-up.example.net/x)",
        )
    )


def test_body_non_http_link_rejected():
    assert "http(s)" in errors_of(GOOD_MDX + "\n[click](javascript:alert(1))\n")


def test_body_ftp_link_rejected():
    assert "http(s)" in errors_of(GOOD_MDX + "\n[dl](ftp://example.com/x)\n")


def test_top_story_scheme_lookalike_rejected():
    # 'httpanything://...' passes a startswith('http') check; strict parse must not
    assert "url" in errors_of(
        swap('url: "https://example.com/cve-2026-1234"',
             'url: "httpanything://example.com/x"')
    )


def test_top_story_javascript_url_rejected():
    assert "url" in errors_of(
        swap('url: "https://example.com/cve-2026-1234"',
             'url: "javascript:alert(1)"')
    )


def test_trailing_slash_url_still_matches():
    check(swap(
        'url: "https://example.com/cve-2026-1234"',
        'url: "https://example.com/cve-2026-1234/"',
    ))


def test_body_h1_rejected():
    assert "h1" in errors_of(GOOD_MDX + "\n# Top-level heading\n")


def test_body_import_rejected():
    assert "import" in errors_of(GOOD_MDX + "\nimport Chart from './chart'\n")


def test_body_html_rejected():
    assert "unescaped '<'" in errors_of(GOOD_MDX + "\n<div>hi</div>\n")


def test_body_version_comparison_rejected():
    # '<= 2.10.4' / '< 2.6.0' break MDX just like a tag does.
    assert "unescaped '<'" in errors_of(GOOD_MDX + "\nGravity Forms <= 2.10.4 is affected.\n")


def test_body_escaped_lt_allowed():
    check(GOOD_MDX + "\nGravity Forms \\<= 2.10.4 is affected.\n")


def test_body_unescaped_brace_rejected():
    msg = errors_of(GOOD_MDX + "\nA config value {like_this} breaks MDX.\n")
    assert "brace" in msg


def test_body_escaped_brace_allowed():
    check(GOOD_MDX + "\nA config value \\{like\\_this\\} is fine.\n")


def test_empty_body_rejected():
    head, _, _ = GOOD_MDX.partition("\n\n## ")
    assert "body" in errors_of(head + "\n")


def test_all_violations_collected():
    bad = swap('top_category: "Vulnerabilities & CVEs"', 'top_category: "Nope"')
    bad = bad.replace(f'date: "{DATE}"', 'date: "1999-01-01T00:00:00Z"')
    msg = errors_of(bad)
    assert "top_category" in msg and "date" in msg


def test_filename_and_date_iso():
    now = datetime(2026, 7, 14, 15, 3, 21, tzinfo=timezone.utc)
    assert mdx.filename_for(now) == "2026-07-14-1503.mdx"
    assert mdx.date_iso_for(now) == "2026-07-14T15:03:21Z"


# --- repair: deterministic fixes for LLM slips ------------------------------

def test_repair_preserves_overlong_title_for_rewriting():
    long_title = ("SonicWall SMA 1000 Zero-Day Vulnerabilities CVE-2026-15409 and"
                  " CVE-2026-15410 Exploited in the Wild")
    content = GOOD_MDX.replace('title: "Critical RCE in WidgetServer"',
                               f'title: "{long_title}"')
    repaired = mdx.repair_frontmatter(content)
    import re
    title = re.search(r'^title: "(.*)"$', repaired, re.M).group(1)
    assert title == long_title
    assert "title exceeds" in errors_of(repaired)


def test_repair_leaves_short_title_and_top_stories_untouched():
    assert mdx.repair_frontmatter(GOOD_MDX) == GOOD_MDX


# --- repair: generic/timestamped titles fall back to top_stories[0] --------
# The model complies with "use the top story's headline" most of the time but
# occasionally reverts to the Slack header's own generic label instead. That
# headline is already sitting in top_stories[0], which the prompt defines as
# the same top story, so the fix is mechanical rather than a re-roll.

def swap_frontmatter_title(new: str) -> str:
    """Like swap(), but anchored so it doesn't also touch top_stories[0]'s
    title line, which contains the same 'title: "..."' substring."""
    old = '\ntitle: "Critical RCE in WidgetServer"\n'
    assert old in GOOD_MDX
    return GOOD_MDX.replace(old, f'\n{new}\n')


def test_repair_replaces_generic_title_with_top_story_headline():
    broken = swap_frontmatter_title('title: "CyberSauce Intel — July 14"')
    assert "generic/timestamped" in errors_of(broken)
    repaired = mdx.repair_frontmatter(broken)
    assert 'title: "Critical RCE in WidgetServer"' in repaired
    assert '  - title: "Critical RCE in WidgetServer"' in repaired  # top_stories untouched
    assert check(repaired)


def test_repair_replaces_leading_digit_title_with_top_story_headline():
    broken = swap_frontmatter_title('title: "2026-07-14 digest"')
    repaired = mdx.repair_frontmatter(broken)
    assert 'title: "Critical RCE in WidgetServer"' in repaired
    assert check(repaired)


def test_repair_preserves_long_top_story_for_rewriting():
    long_headline = ("SonicWall SMA 1000 Zero-Day Vulnerabilities CVE-2026-15409 and"
                      " CVE-2026-15410 Exploited in the Wild")
    broken = swap_frontmatter_title('title: "CyberSauce Intel — now"')
    broken = broken.replace(
        '  - title: "Critical RCE in WidgetServer"',
        f'  - title: "{long_headline}"',
    )
    repaired = mdx.repair_frontmatter(broken)
    title = re.search(r'^title: "(.*)"$', repaired, re.M).group(1)
    assert title == long_headline
    assert "title exceeds" in errors_of(repaired)


def test_repair_leaves_generic_title_when_no_top_stories_to_borrow_from():
    # No source_report passed either, so the second fallback tier has
    # nothing to borrow from — this is the genuinely-unfixable case.
    broken = swap_frontmatter_title('title: "CyberSauce Intel — July 14"')
    broken = re.sub(r"\ntop_stories:.*?\n---\n", "\n---\n", broken, flags=re.S)
    assert "top_stories" not in broken
    repaired = mdx.repair_frontmatter(broken)
    assert "generic/timestamped" in errors_of(repaired)


def test_repair_recovers_generic_title_from_report_when_top_stories_missing():
    # top_stories is gone, but the assembly LLM is required to keep story
    # blocks verbatim (prompts/report.md), so the headline still exists in
    # the code-computed Slack report — repair() should find it there.
    broken = swap_frontmatter_title('title: "CyberSauce Intel — July 14"')
    broken = re.sub(r"\ntop_stories:.*?\n---\n", "\n---\n", broken, flags=re.S)
    assert "top_stories" not in broken
    report = "🔥 9 | *Critical RCE in WidgetServer*\n"
    repaired = mdx.repair_frontmatter(broken, report)
    assert 'title: "Critical RCE in WidgetServer"' in repaired
    assert check(repaired)


def test_repair_uses_fallback_title_when_no_story_headline_anywhere():
    # CVE-only digest: no top_stories, and no story-block line in the report,
    # so the only headline available is the caller-supplied CVE fallback.
    broken = swap_frontmatter_title('title: "CyberSauce Intel — July 14"')
    broken = re.sub(r"\ntop_stories:.*?\n---\n", "\n---\n", broken, flags=re.S)
    assert "top_stories" not in broken
    repaired = mdx.repair_frontmatter(
        broken, "no story lines here", fallback_title="Critical RCE in WidgetServer"
    )
    assert 'title: "Critical RCE in WidgetServer"' in repaired
    assert check(repaired)


def test_repair_prefers_report_story_headline_over_fallback_title():
    broken = swap_frontmatter_title('title: "CyberSauce Intel — July 14"')
    broken = re.sub(r"\ntop_stories:.*?\n---\n", "\n---\n", broken, flags=re.S)
    report = "🔥 9 | *Critical RCE in WidgetServer*\n"
    repaired = mdx.repair_frontmatter(
        broken, report, fallback_title="A weaker CVE headline"
    )
    assert 'title: "Critical RCE in WidgetServer"' in repaired
    assert "weaker CVE headline" not in repaired


def test_repair_preserves_long_fallback_for_rewriting():
    long_headline = ("SonicWall SMA 1000 Zero-Day Vulnerabilities CVE-2026-15409 and"
                     " CVE-2026-15410 Exploited in the Wild")
    broken = swap_frontmatter_title('title: "CyberSauce Intel — now"')
    broken = re.sub(r"\ntop_stories:.*?\n---\n", "\n---\n", broken, flags=re.S)
    repaired = mdx.repair_frontmatter(broken, "", fallback_title=long_headline)
    title = re.search(r'^title: "(.*)"$', repaired, re.M).group(1)
    assert title == long_headline
    assert "title exceeds" in errors_of(repaired)


def test_best_report_headline_picks_highest_impact():
    report = (
        "⚠️ 5 | *Lower impact story*\n"
        "🔥 9 | *Higher impact story*\n"
        "📌 3 | *Lowest impact story*\n"
    )
    assert mdx._best_report_headline(report) == "Higher impact story"


def test_best_report_headline_matches_update_prefixed_line():
    report = "↑ UPDATE | 🚨 7 | *Updated headline*\n"
    assert mdx._best_report_headline(report) == "Updated headline"


def test_best_report_headline_unescapes_mrkdwn():
    report = "🔥 9 | *Foo &amp; Bar &lt;Baz&gt;*\n"
    assert mdx._best_report_headline(report) == "Foo & Bar <Baz>"


def test_best_report_headline_matches_warning_tier_emoji():
    # ⚠️ is two code points (U+26A0 U+FE0F); a char class would match only the
    # first and skip the line. Its headline must still be found.
    report = "⚠️ 5 | *Some headline*\n"
    assert mdx._best_report_headline(report) == "Some headline"


def test_best_report_headline_returns_none_when_no_story_lines():
    assert mdx._best_report_headline("no story lines here") is None


def test_repair_never_escapes_frontmatter():
    r"""'\<' inside a YAML double-quoted scalar is a scanner error, so the
    frontmatter must be left exactly as-is."""
    text = swap('excerpt: "A CVSS 9.8 unauthenticated RCE in WidgetServer headlines this run."',
                'excerpt: "Affects marimo < 0.23.15 and similar builds."')
    repaired = mdx.repair_frontmatter(text)
    assert 'excerpt: "Affects marimo < 0.23.15 and similar builds."' in repaired
    assert check(repaired)


def test_repair_never_clips_overlong_title():
    long_title = "Critical Remote Code Execution Chain Discovered in WidgetServer Core Affecting Many Versions"
    text = swap('title: "Critical RCE in WidgetServer"\n', f'title: "{long_title}"\n')
    title = re.search(r'^title: "(.*)"$', mdx.repair_frontmatter(text), re.M).group(1)
    assert title == long_title


@pytest.mark.parametrize("headline,shorter", [
    ("Maersk confirms breach of legacy system as WhiteArmor demands $5 million ransom",
     "Maersk confirms legacy system breach; WhiteArmor demands $5 million"),
    ("Microsoft November 2026 Patch Tuesday fixes 1,094 flaws including exploited Outlook zero-day",
     "Microsoft patches 1,094 flaws, including exploited Outlook zero-day"),
])
def test_long_title_is_rewritten_without_changing_other_content(monkeypatch, headline, shorter):
    text = swap_frontmatter_title(f'title: "{headline}"')
    calls = []

    def rewrite(prompt, config, **kwargs):
        calls.append((prompt, kwargs))
        assert headline in prompt.user
        assert headline not in prompt.system
        assert "complete" in prompt.system
        return json.dumps({"title": shorter})

    monkeypatch.setattr(mdx, "synthesize", rewrite)
    config = make_config(mdx={"model": "test/mdx"})
    rewritten = mdx.rewrite_title(text, SOURCE_REPORT, config)
    import yaml
    before = yaml.safe_load(text.split("---")[1])
    after = yaml.safe_load(rewritten.split("---")[1])
    assert after.pop("title") == shorter
    before.pop("title")
    assert before == after
    assert rewritten.split("\n---", 1)[1] == text.split("\n---", 1)[1]
    assert check(rewritten)
    assert len(calls) == 1
    assert calls[0][1]["model"] == "test/mdx"


@pytest.mark.parametrize("bad_title,full_title", [
    ("Microsoft November 2026 Patch Tuesday fixes 1,094 flaws including",
     "Microsoft November 2026 Patch Tuesday fixes 1,094 flaws including exploited Outlook zero-day"),
    ("Maersk confirms breach of legacy system as WhiteArmor demands $5",
     "Maersk confirms breach of legacy system as WhiteArmor demands $5 million ransom"),
])
def test_clipped_titles_fail_validation_and_are_rewritten(monkeypatch, bad_title, full_title):
    text = swap_frontmatter_title(f'title: "{bad_title}"').replace(
        '  - title: "Critical RCE in WidgetServer"', f'  - title: "{full_title}"')
    assert "title" in errors_of(text)
    shorter = "Maersk confirms legacy system breach" if "Maersk" in bad_title else "Microsoft patches exploited Outlook zero-day"
    monkeypatch.setattr(mdx, "synthesize", lambda *a, **k: json.dumps({"title": shorter}))
    assert check(mdx.rewrite_title(text, SOURCE_REPORT, make_config()))


@pytest.mark.parametrize("response", [
    'not JSON', '[]', '{"title": ""}', '{"title": null}',
    json.dumps({"title": "X" * 71}),
    '{"title": "Microsoft patches flaws including"}',
    '{"title": "CyberSauce Intel digest"}',
])
def test_invalid_rewrite_is_rejected(monkeypatch, response):
    text = swap_frontmatter_title(f'title: "{"X" * 71}"')
    monkeypatch.setattr(mdx, "synthesize", lambda *a, **k: response)
    with pytest.raises(mdx.MdxValidationError):
        mdx.rewrite_title(text, SOURCE_REPORT, make_config())


def test_valid_title_needs_no_extra_model_call(monkeypatch):
    def unexpected(*a, **k):
        raise AssertionError("valid headline must not need rewriting")
    monkeypatch.setattr(mdx, "synthesize", unexpected)
    assert mdx.rewrite_title(GOOD_MDX, SOURCE_REPORT, make_config()) == GOOD_MDX
    # A genuine $5 price must not be treated as a clipped $5 million amount.
    text = swap_frontmatter_title('title: "Vendor lowers subscription price to $5"')
    assert mdx.rewrite_title(text, SOURCE_REPORT, make_config()) == text


def test_generate_falls_back_to_main_model_on_empty_response(monkeypatch):
    calls = []

    def fake_synthesize(prompt, config, model=None, max_tokens=None, reasoning=None):
        calls.append({"model": model, "max_tokens": max_tokens, "reasoning": reasoning})
        if len(calls) == 1:
            raise EmptyResponseError("LLM returned an empty response")
        return "mdx content"

    monkeypatch.setattr(mdx, "synthesize", fake_synthesize)
    config = make_config(mdx={"enabled": True, "model": "z-ai/glm-5.2"})
    assert mdx.generate_frontmatter("report", config, "2026-08-13") == "mdx content"
    assert calls[0]["model"] == "z-ai/glm-5.2"
    assert calls[0]["max_tokens"] == mdx.FRONTMATTER_MAX_TOKENS
    assert calls[0]["reasoning"] == {"max_tokens": mdx.REASONING_MAX_TOKENS}
    # Fallback: the configured main model, with no reasoning knob.
    assert calls[1]["model"] is None
    assert calls[1]["max_tokens"] == mdx.FRONTMATTER_MAX_TOKENS
    assert calls[1]["reasoning"] is None


def test_generate_does_not_retry_non_empty_failures(monkeypatch):
    calls = []

    def fake_synthesize(prompt, config, model=None, max_tokens=None, reasoning=None):
        calls.append(model)
        raise RuntimeError("boom")

    monkeypatch.setattr(mdx, "synthesize", fake_synthesize)
    config = make_config(mdx={"enabled": True, "model": "z-ai/glm-5.2"})
    with pytest.raises(RuntimeError, match="boom"):
        mdx.generate_frontmatter("report", config, "2026-08-13")
    assert len(calls) == 1


def test_generate_fallback_empty_response_propagates(monkeypatch):
    calls = []

    def fake_synthesize(prompt, config, model=None, max_tokens=None, reasoning=None):
        calls.append(model)
        raise EmptyResponseError("LLM returned an empty response")

    monkeypatch.setattr(mdx, "synthesize", fake_synthesize)
    config = make_config(mdx={"enabled": True, "model": "z-ai/glm-5.2"})
    with pytest.raises(EmptyResponseError):
        mdx.generate_frontmatter("report", config, "2026-08-13")
    assert len(calls) == 2  # one retry, not an infinite loop


def test_truncated_frontmatter_detection():
    # Complete frontmatter: never flagged, whether or not a body follows.
    assert not mdx._truncated_frontmatter('---\ntitle: "x"\n---\n\nbody')
    assert not mdx._truncated_frontmatter('---\ntitle: "x"\n---')
    # ...including when the model wrapped it in a fence.
    assert not mdx._truncated_frontmatter('```mdx\n---\ntitle: "x"\n---\n```')
    # Cut off by max_tokens: opens with ---, never closes.
    assert mdx._truncated_frontmatter('---\ntitle: "x"\nexcerpt: "cut off here')
    # Not frontmatter at all is someone else's error — validate() names it.
    assert not mdx._truncated_frontmatter("not frontmatter at all")


def test_generate_falls_back_to_main_model_on_truncated_frontmatter(monkeypatch):
    calls = []

    def fake_synthesize(prompt, config, model=None, max_tokens=None, reasoning=None):
        calls.append({"model": model, "max_tokens": max_tokens, "reasoning": reasoning})
        if len(calls) == 1:
            # Non-empty but cut off before the closing delimiter: this is what
            # a reasoning-heavy draw produces, and EmptyResponseError misses it.
            return '---\ntitle: "Critical RCE in Widget'
        return '---\ntitle: "Critical RCE in WidgetServer"\n---'

    monkeypatch.setattr(mdx, "synthesize", fake_synthesize)
    config = make_config(mdx={"enabled": True, "model": "z-ai/glm-5.2"})
    out = mdx.generate_frontmatter("report", config, "2026-08-13")
    assert out == '---\ntitle: "Critical RCE in WidgetServer"\n---'
    assert len(calls) == 2
    # Fallback: the configured main model, with no reasoning knob.
    assert calls[1]["model"] is None
    assert calls[1]["reasoning"] is None


def test_generate_keeps_intact_primary_frontmatter(monkeypatch):
    calls = []

    def fake_synthesize(prompt, config, model=None, max_tokens=None, reasoning=None):
        calls.append(model)
        return '---\ntitle: "x"\n---'

    monkeypatch.setattr(mdx, "synthesize", fake_synthesize)
    config = make_config(mdx={"enabled": True, "model": "z-ai/glm-5.2"})
    mdx.generate_frontmatter("report", config, "2026-08-13")
    assert calls == ["z-ai/glm-5.2"]  # no needless second call


def test_body_flat_bullet_bullet_rejected():
    # Backstop: a story block that degraded to generic items ("- • ...") must
    # never be published as a flat, unindented list.
    assert "degraded" in errors_of(GOOD_MDX + "\n- • stray bullet\n")


def test_body_flat_headline_rejected():
    assert "degraded" in errors_of(GOOD_MDX + "\n- 7 | **Headline lost its emoji and link**\n")


def test_best_report_headline_without_tier_emoji():
    report = "🚨 *ACTIVE*\n7 | *Emojiless headline*\nTLDR\n"
    assert mdx._best_report_headline(report) == "Emojiless headline"
