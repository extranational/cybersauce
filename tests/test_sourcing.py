"""Attribution-based source extraction."""
import pytest

from cybersauce.pipeline import sourcing


def test_registrable_strips_www_and_subdomains():
    assert sourcing.registrable("https://www.cybersecuritynews.com/a") == "cybersecuritynews.com"
    assert sourcing.registrable("https://web-assets.claroty.com/x.pdf") == "claroty.com"


def test_registrable_handles_multipart_tld():
    assert sourcing.registrable("https://news.example.co.uk/a") == "example.co.uk"


def test_same_site_matches_across_subdomains():
    assert sourcing.same_site("https://cybersecuritynews.com/a",
                              "https://www.cybersecuritynews.com/b") is True
    assert sourcing.same_site("https://securityweek.com/a",
                              "https://web-assets.claroty.com/r.pdf") is False


def test_registrable_on_garbage_returns_empty():
    assert sourcing.registrable("not a url") == ""


# Verbatim constructions observed in the corpus examples.
ATTRIBUTIONS = [
    "Nearly one in five of the systems sits a single connection away, according to new research from Claroty.",
    "Microsoft said in a report shared with Cyber Security News (CSN) that the operation targets travelers worldwide.",
    "Claroty's report outlines practical steps for strengthening data center operational resilience.",
    "Analysts at OpenSource Malware identified the activity and named the technique NullReceiver.",
    "The campaign was detailed by the vendor, according to a report published today.",
]


@pytest.mark.parametrize("sentence", ATTRIBUTIONS)
def test_is_attribution_matches_corpus_forms(sentence):
    assert sourcing.is_attribution(sentence) is True


@pytest.mark.parametrize("sentence", [
    "Nullreceiver works by reading the recipient address from the latest outgoing transaction.",
    "Patch immediately and rotate credentials.",
    "",
])
def test_is_attribution_rejects_plain_prose(sentence):
    assert sourcing.is_attribution(sentence) is False


def test_split_sentences_returns_offsets():
    text = "One thing happened. Then another! And a third?"
    spans = sourcing.split_sentences(text)
    assert [s for _, _, s in spans] == [
        "One thing happened.", "Then another!", "And a third?"]
    start, end, sentence = spans[1]
    assert text[start:end] == sentence


# (entity named in the article, source URL) — all four fetchable corpus examples
CORROBORATED = [
    ("Claroty", "https://web-assets.claroty.com/resource-downloads/team82-data-center-report.pdf"),
    ("Microsoft", "https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch/"),
    ("OpenSource Malware", "https://opensourcemalware.com/blog/nullreceiver-dprk-c2-technique"),
    ("Jesta", "https://jesta.ai/blog/darkreasoning"),
]


@pytest.mark.parametrize("entity,url", CORROBORATED)
def test_corroborates_on_real_examples(entity, url):
    assert sourcing.corroborates(entity, url) is True


def test_corroborates_rejects_unrelated_domain():
    assert sourcing.corroborates("Claroty", "https://bleepingcomputer.com/news/x") is False


def test_corroborates_matches_path_when_domain_differs():
    # research hosted on a platform: the org name survives in the path
    assert sourcing.corroborates(
        "Volexity", "https://github.com/volexity/threat-intel") is True


def test_entities_pulls_capitalized_names():
    got = sourcing.entities(
        "Microsoft said in a report shared with Cyber Security News that the operation spread.")
    assert "Microsoft" in got


def test_entities_skips_sentence_initial_stopwords():
    got = sourcing.entities("According to new research from Claroty, exposure is wide.")
    assert "Claroty" in got
    assert "According" not in got


def test_rewrite_arxiv_abs_prefers_discovered_html_link():
    links = ["https://arxiv.org/pdf/2608.00150",
             "https://arxiv.org/html/2608.00150v1"]
    assert sourcing.rewrite_url("https://arxiv.org/abs/2608.00150", links) == (
        "https://arxiv.org/html/2608.00150v1")


def test_rewrite_arxiv_abs_falls_back_to_v1():
    assert sourcing.rewrite_url("https://arxiv.org/abs/2608.00150") == (
        "https://arxiv.org/html/2608.00150v1")


def test_rewrite_arxiv_never_returns_pdf():
    links = ["https://arxiv.org/pdf/2608.00150"]
    assert sourcing.rewrite_url("https://arxiv.org/abs/2608.00150", links).endswith(
        "/html/2608.00150v1")


def test_rewrite_leaves_other_urls_alone():
    url = "https://jesta.ai/blog/darkreasoning"
    assert sourcing.rewrite_url(url) == url


def _link(url, anchor, sentence):
    return sourcing.PageLink(url=url, anchor=anchor, sentence=sentence)


def test_source_candidates_drops_self_host_links():
    """The Midnight Blizzard case: two of three attribution-shaped links are
    the outlet linking itself."""
    article = "https://cybersecuritynews.com/midnight-blizzard-hijacks-hotel-wi-fi/"
    links = [
        _link("https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch/",
              "a report",
              "Microsoft said in a report shared with Cyber Security News that the operation targets travelers."),
        _link("https://www.cybersecuritynews.com/one-compromised-wi-fi-gateway-can-redirect-every/",
              "A recent report",
              "A recent report on compromised Wi-Fi gateway risks similarly warned about redirection."),
        _link("https://www.cybersecuritynews.com/midnight-blizzard-leverages-teams-chat-to-steal-credentials/",
              "Teams chat credential theft",
              "Midnight Blizzard has previously used Teams chat credential theft tactics, according to prior reporting."),
    ]
    got = sourcing.source_candidates(article, links)
    assert [c.url for c in got] == [
        "https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch/"]
    assert got[0].entity == "Microsoft"
    assert got[0].corroborated is True


def test_source_candidates_requires_attribution():
    article = "https://securityweek.com/story"
    links = [_link("https://ads.example.com/x", "sponsor",
                   "Buy our product for enterprise security today.")]
    assert sourcing.source_candidates(article, links) == []


def test_source_candidates_finds_link_on_later_mention():
    """SecurityWeek names Claroty five times; only the fifth carries the href."""
    article = "https://www.securityweek.com/1-in-5-data-center-assets/"
    links = [_link(
        "https://web-assets.claroty.com/resource-downloads/team82-data-center-report.pdf",
        "Claroty's report",
        "Claroty's report outlines practical steps for strengthening data center resilience.")]
    got = sourcing.source_candidates(article, links)
    assert len(got) == 1 and got[0].corroborated is True


def test_source_candidates_orders_corroborated_first():
    article = "https://outlet.test/story"
    links = [
        _link("https://unrelated.test/page", "elsewhere",
              "The findings were detailed in a report from another party."),
        _link("https://claroty.com/report", "Claroty's report",
              "Claroty's report outlines the exposure in detail."),
    ]
    got = sourcing.source_candidates(article, links)
    assert got[0].url == "https://claroty.com/report"
    assert [c.corroborated for c in got] == [True, False]


def test_source_candidates_dedupes_repeated_urls():
    article = "https://outlet.test/story"
    url = "https://claroty.com/report"
    links = [
        _link(url, "the report", "Claroty's report outlines the exposure."),
        _link(url, "here", "According to Claroty, exposure is wide."),
    ]
    assert len(sourcing.source_candidates(article, links)) == 1


# --- R4 hardening: measured against the corpus, path-only matches produce
# false positives ("May" -> oracle.com/...cspumay2026.html) that must not
# reach the deterministic fallback.

def test_corroborates_domain_requires_domain_not_path():
    assert sourcing.corroborates_domain(
        "Claroty", "https://web-assets.claroty.com/r.pdf") is True
    # path-only match: real corroboration for ranking, not for the fallback
    assert sourcing.corroborates_domain(
        "Volexity", "https://github.com/volexity/threat-intel") is False
    assert sourcing.corroborates("Volexity",
                                 "https://github.com/volexity/threat-intel") is True


def test_entities_drops_month_names():
    """Corpus FP: 'May' matched oracle.com/security-alerts/cspumay2026.html."""
    assert "May" not in sourcing.entities(
        "Oracle published its May 2026 critical patch update, according to a report.")


def test_source_candidates_marks_domain_match():
    article = "https://outlet.test/story"
    links = [
        sourcing.PageLink("https://openai.com/index/our-response-to-tanstack",
                          "response", "TanStack's report outlines the compromise."),
        sourcing.PageLink("https://tanstack.com/blog/npm-postmortem",
                          "postmortem", "TanStack's report outlines the compromise."),
    ]
    got = sourcing.source_candidates(article, links)
    # the org's own domain outranks its name appearing in someone else's path
    assert got[0].url == "https://tanstack.com/blog/npm-postmortem"
    assert got[0].domain_match is True
    assert got[1].domain_match is False and got[1].corroborated is True
