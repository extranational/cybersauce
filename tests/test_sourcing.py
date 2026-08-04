"""Attribution-based source extraction."""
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
