"""W2-P block page i18n and content (F-015)."""

from __future__ import annotations

import pytest

from sidecar.app import classifier_io as cio
from sidecar.app.block_page_i18n import (
    BLOCK_PAGE_STRINGS,
    DECIDED_BY_VALUES,
    LOCALE_CODES,
    infer_decided_by,
    reason_text,
)


@pytest.fixture
def stub_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    fn_globals = cio.build_block_page_html.__globals__
    monkeypatch.setitem(fn_globals, "generate_csrf_token", lambda: "CSRF-FIXED")
    monkeypatch.setitem(
        fn_globals,
        "issue_appeal_token",
        lambda *, tenant_id, user_id, url, csrf_token: f"APPEAL[{tenant_id}|{user_id}|{url}|{csrf_token}]",
    )


@pytest.mark.parametrize("code", LOCALE_CODES)
def test_each_of_the_eight_languages_renders(code: str, stub_tokens) -> None:
    """W2-PF4: the page is rendered on the appliance in the request's language (was: all eight in the
    page and a script choosing; on a real box the CSP refused the script and the page stayed English)."""
    html = cio.build_block_page_html("https://blocked.example/path", "t-acme", "alice", "", lang=code)
    copy = BLOCK_PAGE_STRINGS[code]
    assert f'<html lang="{copy["lang"]}" dir="{copy["dir"]}">' in html
    assert copy["submit"] in html
    others = [c for c in LOCALE_CODES if BLOCK_PAGE_STRINGS[c]["submit"] != copy["submit"]]
    assert not [c for c in others if BLOCK_PAGE_STRINGS[c]["submit"] in html], "one language per page"


def test_arabic_page_is_rtl(stub_tokens) -> None:
    html = cio.build_block_page_html("https://blocked.example/", "t1", "u1", "", lang="ar")
    assert '<html lang="ar" dir="rtl">' in html


def test_display_url_omits_query_string(stub_tokens) -> None:
    url = "https://blocked.example/path?q=secret&x=1"
    html = cio.build_block_page_html(url, "t1", "u1", "")
    headline = html.split("</h1>", 1)[0]
    assert "secret" not in headline
    assert "blocked.example/path" in headline
    assert 'name="url"' in html and "blocked.example/path" in html.split('name="url"', 1)[1][:120]


@pytest.mark.parametrize("decided_by", DECIDED_BY_VALUES)
def test_decided_by_reason_maps(decided_by: str, stub_tokens) -> None:
    html = cio.build_block_page_html(
        "https://blocked.example/",
        "t1",
        "u1",
        "",
        decided_by=decided_by,
        request_id="ref-abc",
    )
    assert f'data-decided-by="{decided_by}"' in html or f"data-decided-by='{decided_by}'" in html
    en = reason_text(decided_by, "en-US")
    assert en in html or en.replace("'", "\\'") in html


def test_infer_decided_by_from_policy_fields() -> None:
    assert infer_decided_by({"reason": "blocklisted"}) == "block_list"
    assert infer_decided_by({"reason": "port not allowed"}) == "port_refused"


def test_no_script_needed_to_read_the_page(stub_tokens) -> None:
    """The texts are in the page itself: nothing is hidden behind a script or a noscript block."""
    html = cio.build_block_page_html("https://blocked.example/", "t1", "u1", "", lang="fr-FR")
    assert "<noscript>" not in html and 'id="bp-i18n"' not in html
    assert BLOCK_PAGE_STRINGS["fr-FR"]["title"] in html
    assert BLOCK_PAGE_STRINGS["en-US"]["title"] not in html
