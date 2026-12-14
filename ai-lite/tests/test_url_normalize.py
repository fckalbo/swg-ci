from train.url_normalize import canonicalize_url, style_variants, url_model_text


def test_scheme_www_slash_case_port_collapse_to_one_form() -> None:
    a = canonicalize_url("HTTP://WWW.Example.COM:443/Login/")
    b = canonicalize_url("https://example.com/login")
    c = canonicalize_url("example.com/login")
    assert a == b == c == "https://example.com/login"


def test_query_order_and_encoding_do_not_change_identity() -> None:
    a = canonicalize_url("https://ex.com/a?b=1&a=2")
    b = canonicalize_url("https://ex.com/a?a=2&b=1")
    c = canonicalize_url("https://ex.com/a?%61=2&b=1")
    assert a == b == c
    assert url_model_text(a) == "ex.com/a?a=2&b=1"


def test_fragment_dropped() -> None:
    assert canonicalize_url("https://ex.com/a#section") == "https://ex.com/a"


def test_garbage_ipv6_is_skipped() -> None:
    assert canonicalize_url("http://[not-an-ip]/x") == ""
    assert canonicalize_url("") == ""


def test_style_variants_canonicalize_to_same_model_text() -> None:
    variants = style_variants("https://Example.com/login")
    texts = {url_model_text(v) for _n, v in variants}
    assert len(texts) == 1
    assert "example.com/login" in texts
