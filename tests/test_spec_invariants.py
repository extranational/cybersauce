"""Spec invariants: the design docs, made executable.

Every assertion here traces to a line in an approved design doc. The point is
not coverage — it is a *return path*. Each spec was validated against a corpus
at design time and then never re-checked against the built system, so drift
between "what we decided" and "what runs" accumulated silently for weeks.

Two kinds of test live here.

**Controls** assert spec rules that ARE honored. They must pass. If a control
goes red the harness itself is broken, not the pipeline.

**Drift** tests are asserted at the SPEC behavior and marked `xfail(strict=True)`
— red on day one, exactly like `test_enrich_cluster_source_seizure_by_attacker
_page`. The day a fix lands they XPASS and strict mode forces the marker off.
The `reason` on each names its source line and its category:

  DRIFT  — the code contradicts an explicit decision in an approved spec.
  CAUSE  — the spec's own root-cause analysis named it; it was never addressed.
  GAP    — the spec is silent and the behavior is wrong in the field.

Sources:
  docs/superpowers/specs/2026-08-03-source-first-enrichment-design.md   [SF]
  docs/superpowers/specs/2026-07-17-triage-enrichment-design.md         [V03]
  docs/superpowers/specs/2026-08-31-syndication-and-r5-recall-design.md [SYN]
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import httpx
import pytest

from cybersauce.models import Config, EnrichmentConfig
from cybersauce.pipeline import enrich, render, sourcing, websearch
from cybersauce.pipeline.triage import Cluster

SPEC_SF = "docs/superpowers/specs/2026-08-03-source-first-enrichment-design.md"


# --- fixtures (mirrors tests/test_enrich.py) ---------------------------------

def _config(tmp_path: Path) -> Config:
    return Config(root=tmp_path, slack_channel="C", model="m", base_url="u",
                  lookback_hours=6, timezone="UTC", nitter_enabled=False,
                  nitter_instances=[],
                  screen={"enabled": True, "heuristics": {"quarantine_score": 3.0,
                          "max_scan_chars": 262144, "allow_patterns": []}})


def _enrich_config(tmp_path: Path) -> Config:
    cfg = _config(tmp_path)
    cfg.enrichment = EnrichmentConfig(max_fetches_per_story=5)
    cfg.paywalled_domains = ["nytimes.com"]
    (tmp_path / "prompts").mkdir(exist_ok=True)
    src = Path(__file__).resolve().parents[1] / "prompts" / "enrich.md"
    shutil.copy(src, tmp_path / "prompts" / "enrich.md")
    return cfg


def _cluster(link="https://corp.test/story", summary="", raw_html="", rows=None):
    row = {"key": "k1", "title": "Story", "link": link, "summary": summary,
           "raw_html": raw_html, "source": "Outlet"}
    return Cluster(label="test-story", impact=9, kind="exploit-activity",
                   cve_ids=[], keys=["k1"], rows=rows or [row])


def _llm(**over) -> str:
    out = {"headline": "h", "tldr": "s", "bullets": ["b"],
           "best_coverage_url": None, "original_source_url": None}
    out.update(over)
    return json.dumps(out)


def _pages(mapping: dict[str, str], record: list | None = None):
    """MockTransport serving `mapping` (url-substring -> html); 404 otherwise."""
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if record is not None:
            record.append(url)
        for frag, html in mapping.items():
            if frag in url:
                return httpx.Response(200, text=html,
                                      headers={"content-type": "text/html"})
        return httpx.Response(404)
    return httpx.Client(transport=httpx.MockTransport(handler))


CLAROTY = ("<p>According to Claroty's report "
           "<a href='https://claroty.test/team82.pdf'>on data centers</a>, "
           "exposure is widespread.</p>")


# --- CONTROLS: spec rules that ARE honored -----------------------------------

def test_control_sf_r4_path_only_match_never_becomes_the_source(tmp_path, monkeypatch):
    """[SF R4] 'A domain match is the only one trusted without review and is
    what the deterministic fallback may pick; a path-only match ... never
    becomes a source on its own.'"""
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    # 'TanStack' appears in the PATH of a rival's URL — the spec's own example.
    html = ("<p>According to TanStack's report "
            "<a href='https://rival.test/our-response-to-the-tanstack-worm'>here</a>, "
            "the package was compromised.</p>")
    client = _pages({"corp.test": html})
    monkeypatch.setattr(enrich, "synthesize",
                        lambda *a, **k: _llm(best_coverage_url="https://corp.test/story"))
    result = enrich.enrich_cluster(_cluster(), _enrich_config(tmp_path), client)
    assert result.original_source_url is None


def test_control_sf_source_first_presentation(tmp_path):
    """[SF] 'Lead the story block with the primary document when one exists;
    coverage becomes the secondary "as reported by" link.'"""
    e = enrich.Enrichment(headline="h", tldr="t", bullets=["b"],
                          best_coverage_url="https://outlet.test/story",
                          original_source_url="https://vendor.test/advisory")
    block = render.story_block(_cluster(), e)
    assert block.index("vendor.test") < block.index("outlet.test")


# --- DRIFT / CAUSE / GAP -----------------------------------------------------

def test_inv_cluster_coverage_link_is_fetched_despite_a_full_search_page(
        tmp_path, monkeypatch):
    """The cluster's own article must be read even when search returns a full
    result set. It is the only page whose citations point at THIS story."""
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    fetched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "brave.com" in url:
            return httpx.Response(200, json={"web": {"results": [
                {"url": f"https://res{i}.test/a", "title": "t", "description": "d"}
                for i in range(5)]}})
        fetched.append(url)
        return httpx.Response(200, text="<p>body</p>",
                              headers={"content-type": "text/html"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(enrich, "synthesize", lambda *a, **k: _llm())
    enrich.enrich_cluster(_cluster(), _enrich_config(tmp_path), client)
    assert any("corp.test/story" in u for u in fetched), (
        f"coverage page never fetched; budget spent on {fetched}")


@pytest.mark.xfail(
    strict=True,
    reason=f"DRIFT — {SPEC_SF} R6: 'Where exactly ONE entity-corroborated "
           "candidate survives, fall back to it deterministically rather than "
           "emitting null.' enrich.py:527 takes the first domain_match in sort "
           "order regardless of how many survived, so an ambiguous field is "
           "resolved by ordering instead of being left to the model.",
)
def test_inv_sf_r6_deterministic_fallback_requires_exactly_one_candidate(
        tmp_path, monkeypatch):
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    html = ("<p>According to Claroty's report "
            "<a href='https://claroty.test/a.pdf'>one</a> the risk is high.</p>"
            "<p>According to Microsoft's report "
            "<a href='https://microsoft.test/b'>two</a> the risk is high.</p>")
    client = _pages({"corp.test": html})
    monkeypatch.setattr(enrich, "synthesize",
                        lambda *a, **k: _llm(best_coverage_url="https://corp.test/story"))
    result = enrich.enrich_cluster(_cluster(), _enrich_config(tmp_path), client)
    assert result.original_source_url is None, (
        "two corroborated candidates survived; R6 permits a deterministic pick "
        f"only when exactly one does (got {result.original_source_url})")


def test_inv_feed_raw_html_is_mined_for_attributed_sources(tmp_path, monkeypatch):
    """The article page 403s; its RSS entry carries the attributed source."""
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    client = _pages({})  # every fetch 404s, as darkreading.com does in SF R8
    monkeypatch.setattr(enrich, "synthesize",
                        lambda *a, **k: _llm(best_coverage_url="https://corp.test/story"))
    cluster = _cluster(raw_html=CLAROTY)
    result = enrich.enrich_cluster(cluster, _enrich_config(tmp_path), client)
    assert result.original_source_url == "https://claroty.test/team82.pdf"


@pytest.mark.xfail(
    strict=True,
    reason=f"DRIFT — {SPEC_SF} is written throughout in the frame of ONE "
           "article and its own citations ('the article names its own source', "
           "R2 'the article's own' domain). The implementation accumulates "
           "attributions across EVERY fetched page (enrich.py:456) and "
           "SourceCandidate records no origin page, so the pipeline cannot "
           "enforce the relationship even in principle. Measured 2026-08-31: "
           "9 of 22 published Source/Coverage pairs (41%) have no citation "
           "link between them.",
)
def test_inv_published_source_is_attributed_by_the_chosen_coverage(
        tmp_path, monkeypatch):
    """A citation harvested from some OTHER page is not this coverage's source."""
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "brave.com" in url:
            return httpx.Response(200, json={"web": {"results": [
                {"url": "https://other.test/a", "title": "t", "description": "d"}]}})
        if "other.test" in url:            # a search hit that cites Claroty
            return httpx.Response(200, text=CLAROTY,
                                  headers={"content-type": "text/html"})
        return httpx.Response(200, text="<p>coverage body, cites nobody</p>",
                              headers={"content-type": "text/html"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    # The model picks OUR article as coverage; it cited nothing.
    monkeypatch.setattr(enrich, "synthesize",
                        lambda *a, **k: _llm(best_coverage_url="https://corp.test/story"))
    result = enrich.enrich_cluster(_cluster(), _enrich_config(tmp_path), client)
    assert result.original_source_url is None, (
        "claroty.test was cited by other.test, not by the chosen coverage; "
        "publishing it under 'Source:' asserts a citation that does not exist")


def test_inv_search_does_not_hide_documents_older_than_the_coverage():
    default = websearch.search.__defaults__
    freshness = default[-1] if default else None
    assert freshness != "pw", (
        "past-week freshness excludes the very documents source-first is for")


@pytest.mark.parametrize("html,expected", [
    ("<p>Read the original post at: "
     "<a href='https://flare.test/snmp-satellite'>flare.test</a></p>",
     "https://flare.test/snmp-satellite"),
    ("<p>Originally published at "
     "<a href='https://easydmarc.test/blog/msp'>MSP HIPAA Compliance</a> "
     "by Mike Anderson.</p>",
     "https://easydmarc.test/blog/msp"),
    ("<p>The post Why Spam Filtering is Not Enough appeared first on "
     "<a href='https://easydmarc.test/blog/spam'>EasyDMARC</a>.</p>",
     "https://easydmarc.test/blog/spam"),
])
def test_inv_syndication_footers_yield_the_original_post(html, expected):
    """CONTROL since 2026-08-31: syndication footers are a candidate kind of
    their own, admitted only when they point at a path (sourcing.has_path)."""
    article = "https://securityboulevard.test/2026/08/story/"
    _, links = enrich._text_and_links(html, article)
    got = sourcing.source_candidates(article, links)
    assert [c.url for c in got] == [expected]


def test_inv_sf_r5_entity_named_upstream_of_its_link_still_corroborates():
    """CONTROL since 2026-08-31: gate 3 scans every sentence on the page for the
    organization, not just the one carrying the href (SF R5)."""
    article = "https://outlet.test/story"
    html = ("<p>Claroty published new research on data-center exposure.</p>"
            "<p>Analysts at the firm identified widespread exposure, detailed "
            "in the <a href='https://claroty.test/team82.pdf'>full report</a>.</p>")
    _, links = enrich._text_and_links(html, article)
    got = sourcing.source_candidates(article, links)
    assert got and got[0].domain_match, (
        "entity named one sentence upstream of its own href; R5 requires the "
        f"scan to reach it (got {got})")


def test_inv_feed_attribution_origin_is_the_rows_own_link():
    """[SP P1] A feed candidate's origin is the article the RSS entry is,
    not the feed. _feed_attributions passes the row link as the base."""
    cluster = _cluster(raw_html=CLAROTY)
    got = enrich._feed_attributions(cluster)
    assert [c.origin for c in got] == ["https://corp.test/story"]


def test_inv_the_same_paper_is_not_published_as_both_coverage_and_source(
        tmp_path, monkeypatch):
    """[SP P5] Story llm-agent-context-exfiltration shipped Coverage
    arxiv.org/html/2608.27800v1 and Source doi.org/10.48550/arxiv.2608.27800 --
    the same paper twice. same_site() waved it through because the registrable
    domains genuinely differ."""
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    cluster = _cluster(summary="paper at https://arxiv.org/html/2608.27800v1 "
                               "doi https://doi.org/10.48550/arxiv.2608.27800")
    client = _pages({})
    monkeypatch.setattr(enrich, "synthesize", lambda *a, **k: _llm(
        best_coverage_url="https://arxiv.org/html/2608.27800v1",
        original_source_url="https://doi.org/10.48550/arxiv.2608.27800"))
    result = enrich.enrich_cluster(cluster, _enrich_config(tmp_path), client)
    assert result.best_coverage_url == "https://arxiv.org/html/2608.27800v1"
    assert result.original_source_url is None, (
        "coverage and source are the same paper under two URL forms")
