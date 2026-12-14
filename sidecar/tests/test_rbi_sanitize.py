from sidecar.app.classifier_utils import sanitize_url_for_logging


def test_sanitize_url_strips_full_query_including_t_and_code() -> None:
    url = "https://hop/connect?foo=1&t=secret&code=oauth"
    assert sanitize_url_for_logging(url) == "https://hop/connect"


def test_sanitize_url_unchanged_without_query() -> None:
    url = "https://example.com/path"
    assert sanitize_url_for_logging(url) == url