"""Admin policy list pagination helper."""

from sidecar.app.admin import _paginate_sorted_domains


def test_paginate_sorted_domains_basic():
    """Verify paginate sorted domains basic."""
    s = {"z.com", "a.com", "m.com"}
    page1, total = _paginate_sorted_domains(s, page=1, page_size=2, q="")
    assert total == 3
    assert page1 == ["a.com", "m.com"]
    page2, total2 = _paginate_sorted_domains(s, page=2, page_size=2, q="")
    assert total2 == 3
    assert page2 == ["z.com"]


def test_paginate_sorted_domains_filter_q():
    """Verify paginate sorted domains filter q."""
    s = {"alpha.example", "beta.test", "alphabet.com"}
    out, total = _paginate_sorted_domains(s, page=1, page_size=10, q="alp")
    assert total == 2
    assert out == ["alpha.example", "alphabet.com"]
