import pytest

from seedkeeper_agent.matching import RANK_EXACT_HOST, RANK_SUBDOMAIN, compact_domain, match_entry


def m(page, host=None, urls=(), submit=None):
    return match_entry(page, submit, ([host] if host else []) + list(urls))


def test_exact_and_subdomain():
    assert m("https://example.com/login", "example.com").rank >= RANK_EXACT_HOST
    sub = m("https://login.example.com/", "example.com")
    assert RANK_SUBDOMAIN <= sub.rank < RANK_EXACT_HOST


def test_never_parent_of_entry_host():
    assert m("https://example.com/", "login.example.com") is None


def test_lookalike_domains_do_not_match():
    assert m("https://paypa1.com/", "paypal.com") is None
    assert m("https://paypal.com.evil.net/", "paypal.com") is None
    assert m("https://evilexample.com/", "example.com") is None


def test_idn_homograph_does_not_match():
    # Cyrillic "а" in pаypal
    assert m("https://xn--pypal-4ve.com/", "paypal.com") is None


def test_www_ignored():
    assert m("https://www.example.com/", "example.com").rank >= RANK_EXACT_HOST
    assert m("https://example.com/", "www.example.com").rank >= RANK_EXACT_HOST


def test_http_page_is_manual_only():
    res = m("http://example.com/", "example.com")
    assert res is not None and not res.auto_fill


def test_http_entry_on_https_page_is_manual_only():
    res = m("https://example.com/", None, urls=["http://example.com"])
    assert res is not None and not res.auto_fill


def test_port_must_match():
    assert m("https://example.com:8443/", None, urls=["https://example.com:8443"]) is not None
    assert m("https://example.com/", None, urls=["https://example.com:8443"]) is None
    assert m("https://example.com:443/", None, urls=["https://example.com:443"]) is not None


def test_path_only_ranks():
    plain = m("https://example.com/login/form", None, urls=["https://example.com"])
    with_path = m("https://example.com/login/form", None, urls=["https://example.com/login"])
    other_path = m("https://example.com/account", None, urls=["https://example.com/login"])
    assert with_path.rank > plain.rank
    assert other_path is not None


def test_wildcards_never_cover_a_public_suffix():
    assert m("https://a.example.co.uk/", "*.example.co.uk") is not None
    assert m("https://anything.co.uk/", None, urls=["*.co.uk"]) is None
    assert m("https://anything.com/", None, urls=["*.com"]) is None


def test_entry_on_public_suffix_does_not_match_subdomains():
    assert m("https://evil.github.io/", "github.io") is None


def test_submit_url_on_third_site_is_manual_only():
    res = m("https://example.com/", "example.com", submit="https://collector.evil.net/post")
    assert not res.auto_fill
    same_site = m("https://example.com/", "example.com", submit="https://auth.example.com/post")
    assert same_site.auto_fill


def test_non_web_schemes_never_match():
    assert m("file:///home/user/example.com.html", "example.com") is None
    assert m("chrome-extension://abc/page.html", "abc") is None


@pytest.mark.parametrize("url,expected", [
    ("https://accounts.google.com/login/", "accounts.google.com"),
    ("https://www.github.com/login?x=1", "github.com"),
    ("https://example.com:443/", "example.com"),
    ("https://example.com:8443/a", "example.com:8443"),
    ("http://intranet:8080/a", "intranet:8080"),
    ("https://bücher.example/", "xn--bcher-kva.example"),
])
def test_compact_domain(url, expected):
    assert compact_domain(url) == expected


@pytest.mark.parametrize("saved_on,page,auto_fill", [
    ("https://accounts.google.com/login/", "https://accounts.google.com/signin", True),
    ("https://example.com:8443/a", "https://example.com:8443/b", True),
    ("http://intranet:8080/a", "http://intranet:8080/", False),  # http page: manual only
    ("http://example.org/", "https://example.org/", True),  # saved on http, now on https
])
def test_compact_domain_matches_the_page_it_was_saved_on(saved_on, page, auto_fill):
    res = m(page, compact_domain(saved_on))
    assert res is not None and res.auto_fill == auto_fill


def test_compact_domain_keeps_port_restriction():
    assert m("https://example.com/", compact_domain("https://example.com:8443/")) is None
