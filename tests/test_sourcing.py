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
