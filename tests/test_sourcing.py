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


# --- S1/S2: syndication footers, admitted only when they name a post.
# Measured 2026-08-31 over 12,001 corpus items: 114 off-host footer links carry
# a path and are all real articles; 22 carry none and are all homepages.
# See docs/superpowers/specs/2026-08-31-syndication-and-r5-recall-design.md

def test_is_syndication_matches_the_generated_footer_forms():
    assert sourcing.is_syndication("Read the original post at: flare.io")
    assert sourcing.is_syndication("Originally published at EasyDMARC by Mike.")
    assert sourcing.is_syndication("The post Why Spam appeared first on EasyDMARC .")
    assert not sourcing.is_syndication("The post was widely shared afterwards.")


def test_has_path_separates_a_post_from_a_bare_host():
    assert sourcing.has_path("https://easydmarc.com/blog/msp") is True
    assert sourcing.has_path("https://cyberscoop.com") is False
    assert sourcing.has_path("https://cyberscoop.com/") is False


def test_syndication_footer_naming_a_bare_host_is_not_a_source():
    """fedscoop/statescoop/defensescoop all footer as 'appeared first on
    CyberScoop' and yield a naked cyberscoop.com. same_site() cannot catch it —
    the registrable domains genuinely differ — so the path gate must."""
    article = "https://fedscoop.test/treasury-tax-code-ot-cyberattacks/"
    links = [_link("https://cyberscoop.test", "CyberScoop",
                   "The post Tom Cotton prods Treasury appeared first on CyberScoop .")]
    assert sourcing.source_candidates(article, links) == []


def test_syndication_candidate_is_labelled_by_kind():
    article = "https://securityboulevard.test/2026/08/story/"
    links = [_link("https://easydmarc.test/blog/spam", "EasyDMARC",
                   "The post Why Spam Filtering appeared first on EasyDMARC .")]
    got = sourcing.source_candidates(article, links)
    assert [c.kind for c in got] == ["syndication"]


def test_attribution_candidate_keeps_the_default_kind():
    article = "https://outlet.test/story"
    links = [_link("https://claroty.test/r.pdf", "the report",
                   "Claroty's report outlines the exposure.")]
    assert sourcing.source_candidates(article, links)[0].kind == "attribution"


# --- S4 (SF R5): gate 3 reads the whole page, not just the link's sentence.

def test_entity_named_in_an_earlier_sentence_corroborates_the_link():
    article = "https://outlet.test/story"
    page = ("Claroty published new research on data-center exposure.",
            "Analysts at the firm identified widespread exposure, "
            "detailed in the full report .")
    links = [sourcing.PageLink("https://claroty.test/team82.pdf", "full report",
                               page[1], page_sentences=page)]
    got = sourcing.source_candidates(article, links)
    assert got[0].entity == "Claroty" and got[0].domain_match is True


def test_the_links_own_sentence_wins_over_a_page_wide_mention():
    """Nearest mention first, so the pre-R5 answer survives wherever it existed."""
    article = "https://outlet.test/story"
    page = ("Microsoft published an advisory this week.",
            "Claroty's report outlines the exposure.")
    links = [sourcing.PageLink("https://claroty.test/team82.pdf", "report",
                               page[1], page_sentences=page)]
    assert sourcing.source_candidates(article, links)[0].entity == "Claroty"


def test_page_wide_scan_cannot_admit_an_unattributed_link():
    """R5 widens gate 3 only. A link whose sentence carries no attribution and
    no footer stays out, however often its owner is named elsewhere."""
    article = "https://outlet.test/story"
    page = ("Claroty published new research on data-center exposure.",
            "The company also sells sensors .")
    links = [sourcing.PageLink("https://claroty.test/team82.pdf", "sensors",
                               page[1], page_sentences=page)]
    assert sourcing.source_candidates(article, links) == []


def test_page_wide_scan_does_not_corroborate_on_a_path_only_match():
    """Corpus FP, 2026-08-31: the bare token "Security", lifted from a sentence
    about alert triage, path-matched
    darkreading.com/identity-access-management-security/... and would have
    reached the model labelled as the organization behind the link. Only the
    domain arm is trusted across a distance; the path arm stays in the link's
    own sentence."""
    article = "https://securityboulevard.test/2026/08/what-is-posture-management/"
    page = ("Detecting an alert takes hours. Security teams struggle .",
            "According to a report, identity risk is rising .")
    links = [sourcing.PageLink(
        "https://darkreading.test/identity-access-management-security/predictions",
        "predictions", page[1], page_sentences=page)]
    got = sourcing.source_candidates(article, links)
    assert got, "gate 2 still admits it — this is about corroboration only"
    assert got[0].corroborated is False and got[0].entity == ""


def test_path_only_match_in_the_links_own_sentence_still_corroborates():
    """The narrow arm is kept where it is evidence about *this* sentence."""
    article = "https://outlet.test/story"
    links = [_link("https://github.test/volexity/threat-intel", "repo",
                   "According to Volexity, the implant persists.")]
    got = sourcing.source_candidates(article, links)
    assert got[0].corroborated is True and got[0].domain_match is False


def test_has_path_ignores_query_and_fragment():
    assert sourcing.has_path("https://cyberscoop.com/?utm_source=rss") is False
    assert sourcing.has_path("https://cyberscoop.com/#latest") is False
    assert sourcing.has_path("https://cyberscoop.com//") is False
    assert sourcing.has_path("cyberscoop.com/story") is False   # no host parsed


def test_source_candidate_records_its_origin_page():
    """[SP P1] The candidate remembers which page's markup produced it."""
    article = "https://outlet.test/story"
    link = sourcing.PageLink(
        url="https://claroty.test/team82.pdf", anchor="the full report",
        sentence="According to Claroty's report the exposure is widespread.")
    got = sourcing.source_candidates(article, [link])
    assert len(got) == 1
    assert got[0].origin == article


def test_source_candidate_origin_is_per_call_not_per_link():
    """Two pages citing the same document yield two origins, not one."""
    link = sourcing.PageLink(
        url="https://claroty.test/team82.pdf", anchor="report",
        sentence="According to Claroty's report the exposure is widespread.")
    a = sourcing.source_candidates("https://one.test/x", [link])[0]
    b = sourcing.source_candidates("https://two.test/y", [link])[0]
    assert (a.origin, b.origin) == ("https://one.test/x", "https://two.test/y")


def test_document_id_collapses_arxiv_url_forms():
    """[SP P5] abs/html/pdf and any version suffix are one paper."""
    for url in ("https://arxiv.org/abs/2608.27800",
                "https://arxiv.org/html/2608.27800v1",
                "https://arxiv.org/html/2608.27800v3",
                "https://arxiv.org/pdf/2608.27800",
                "https://www.arxiv.org/abs/2608.27800"):
        assert sourcing.document_id(url) == "arxiv:2608.27800", url


def test_document_id_collapses_the_arxiv_doi():
    """The 10.48550 prefix is arXiv's own DOI namespace; case varies in the wild."""
    assert sourcing.document_id(
        "https://doi.org/10.48550/arxiv.2608.27800") == "arxiv:2608.27800"
    assert sourcing.document_id(
        "https://doi.org/10.48550/arXiv.2608.27800") == "arxiv:2608.27800"


def test_document_id_is_empty_when_no_rule_applies():
    assert sourcing.document_id("https://claroty.test/team82.pdf") == ""
    assert sourcing.document_id("https://doi.org/10.1000/other.123") == ""
    assert sourcing.document_id("not a url") == ""


def test_same_document_never_matches_two_unknown_urls():
    """Empty ids must not collapse everything into one document."""
    assert sourcing.same_document("https://a.test/x", "https://b.test/y") is False
    assert sourcing.same_document("https://arxiv.org/abs/2608.27800",
                                  "https://doi.org/10.48550/arXiv.2608.27800") is True


def test_document_id_is_case_insensitive_in_the_path():
    """registrable() lowercases the host but not the path, so a capitalized
    /Abs/ would otherwise slip the duplicate guard. The DOI arm already
    tolerates case; the path arm must match it."""
    assert sourcing.document_id(
        "https://ARXIV.org/AbS/2608.27800") == "arxiv:2608.27800"


def test_document_id_does_not_collapse_distinct_neighbouring_ids():
    """No right boundary on the capture would make a 6-digit id (arXiv's
    stated expansion) a prefix match of a 5-digit one, silently rejecting a
    legitimate source as its own coverage."""
    assert sourcing.document_id(
        "https://arxiv.org/abs/2608.278001") != "arxiv:2608.27800"
    assert sourcing.document_id(
        "https://arxiv.org/abs/2608.27800-supplement") != "arxiv:2608.27800"
    # The forms that ARE the same paper still collapse.
    assert sourcing.document_id("https://arxiv.org/abs/2608.27800v2") == "arxiv:2608.27800"
    assert sourcing.document_id("https://arxiv.org/pdf/2608.27800.pdf") == "arxiv:2608.27800"
