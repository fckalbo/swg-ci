"""W6F LABA-06: when the site check cannot run, the block page says so (and still blocks).

Lab A S44 (2026-12-20): with the AI engine (Triton) stopped, an unlisted site answered
"Access blocked — This site is blocked by your organisation's security policy." The block was right
(fail-closed), the words were not: nothing in the policy blocked the site, the check could not run.

The fix keeps every verdict and fail mode as it was; a fail-closed answer given because the check
could not run now carries its own page ("could not be checked right now", reason "the site check is
temporarily unavailable") in the browser's language.
"""

from __future__ import annotations

import html
from unittest.mock import AsyncMock

import pytest
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier, classifier_io, classifier_ml, classify_inflight
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.block_page_i18n import BLOCK_PAGE_STRINGS, LOCALE_CODES, REASON_I18N
from sidecar.app.block_page_i18n.decided_by import REASON_EN
from sidecar.tests.test_resilience import _patch_resilience_lifespan, _resilience_identity

HAND_WRITTEN = ("en-US", "fr-FR", "ar-SA")


@pytest.fixture(autouse=True)
def _fresh_breaker(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(classifier_ml, "_triton_breaker", classifier_ml._TritonBreaker())
    monkeypatch.setattr(classifier.tracing, "get_tracer", lambda: None)


@pytest.fixture
def stub_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    fn_globals = classifier_io.build_block_page_html.__globals__
    monkeypatch.setitem(fn_globals, "generate_csrf_token", lambda: "CSRF-FIXED")
    monkeypatch.setitem(
        fn_globals,
        "issue_appeal_token",
        lambda *, tenant_id, user_id, url, csrf_token: f"APPEAL[{tenant_id}|{user_id}|{url}|{csrf_token}]",
    )


def _policy_words(code: str) -> list[str]:
    """The pieces of the policy page that must not appear on the check-unavailable page."""
    copy = BLOCK_PAGE_STRINGS[code]
    head = max(copy["headline"].split("{host}"), key=len).strip()
    return [head, copy["blocked"]]


def _classify_with_triton_down(monkeypatch: pytest.MonkeyPatch, *, fail_open: bool, lang: str = ""):
    async def mock_call_triton(*_a, **_k):
        raise classifier_ml.TritonUnavailableError("unreachable")

    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "FAIL_OPEN", fail_open)
    monkeypatch.setattr(config_mod, "fail_open_on_degraded", lambda **_k: fail_open)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "call_triton", mock_call_triton)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
    body = {"url": "http://unlisted-laba06.example/page?q=1", "method": "GET"}
    if lang:
        body["accept_language"] = lang
    try:
        with TestClient(app_main.app) as client:
            return client.post("/classify", json=body)
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)


@pytest.mark.parametrize("lang", HAND_WRITTEN)
def test_ai_engine_down_shows_check_unavailable_page_and_still_blocks(monkeypatch, stub_tokens, lang: str) -> None:
    response = _classify_with_triton_down(monkeypatch, fail_open=False, lang=lang)
    assert response.status_code == 200
    body = response.json()
    # Still fail-closed: nothing about the verdict changes.
    assert body["verdict"] == "block"
    assert body["fail_closed"] is True and body["degraded"] is True and body["cacheable"] is False
    assert body["reason"] == "triton_unavailable"
    page = html.unescape(body.get("block_html") or "")
    assert page, "the person must get a page that says the check could not run"
    copy = BLOCK_PAGE_STRINGS[lang]
    assert f"<title>{copy['unavailable_title']}</title>" in page
    assert REASON_I18N[lang]["degraded"] in page
    assert "unlisted-laba06.example/page" in page
    for words in _policy_words(lang):
        assert words not in page, words


def test_a_page_that_cannot_be_built_never_unblocks(monkeypatch) -> None:
    """The page is a courtesy: if it cannot be built (signing key missing...) the block stands as it was."""
    from sidecar.app import classifier_routes

    def _boom(*_a, **_k):
        raise RuntimeError("JWT private key not found")

    monkeypatch.setattr(classifier_routes, "build_block_page_html", _boom)
    identity = auth_mod.Identity(tenant_id="global", user_id="tester", claims={})
    body = {"verdict": "block", "score": 1.0, "reason": "triton_unavailable", "fail_closed": True,
            "degraded": True, "cacheable": False}
    out = classifier_routes._with_check_unavailable_page(
        dict(body), url="http://x.example/", identity=identity, jwt_raw=None, method="GET"
    )
    assert out == body


def test_fail_open_outage_is_unchanged(monkeypatch) -> None:
    body = _classify_with_triton_down(monkeypatch, fail_open=True).json()
    assert body["verdict"] == "allow"
    assert "block_html" not in body


@pytest.mark.parametrize("code", LOCALE_CODES)
def test_the_page_for_a_check_that_could_not_run_in_every_language(code: str, stub_tokens) -> None:
    page = html.unescape(
        classifier_io.build_block_page_html(
            "https://unlisted.example/x?secret=1", "t1", "u1", "", decided_by="degraded", lang=code
        )
    )
    copy = BLOCK_PAGE_STRINGS[code]
    assert f"<title>{copy['unavailable_title']}</title>" in page
    assert copy["headline_unavailable"].replace("{host}", "<bdi>https://unlisted.example/x</bdi>") in page
    assert REASON_I18N[code]["degraded"] in page
    for words in _policy_words(code):
        assert words not in page, (code, words)
    assert "secret" not in page.split("</h1>", 1)[0]
    assert copy["submit"] in page  # the person can still ask IT to allow the site


def test_reason_words_are_plain_and_translated() -> None:
    en = REASON_EN["degraded"]
    assert "temporarily unavailable" in en and "not a decision about this site" in en
    assert "degraded" not in en.lower()
    for code in LOCALE_CODES:
        if code == "en-US":
            continue
        assert REASON_I18N[code]["degraded"] != en, code
        assert BLOCK_PAGE_STRINGS[code]["headline_unavailable"] != BLOCK_PAGE_STRINGS["en-US"]["headline_unavailable"]
        assert "{host}" in BLOCK_PAGE_STRINGS[code]["headline_unavailable"], code


def test_the_shared_outage_answer_still_carries_no_page() -> None:
    """F-007 / review P3-1: the degraded answer is shared only within one in-flight batch and never
    carries a page; each request gets its own page after coalescing."""
    resp = classifier_io._degraded_classify_response("triton_unavailable", fail_open=False)
    shared = classify_inflight.shared_classify_payload(resp)
    assert shared is not None and shared.get("in_flight_only") is True
    assert "block_html" not in shared["body"]


@pytest.mark.parametrize(
    "body,method,expect_page",
    [
        ({"verdict": "block", "score": 1.0, "reason": "redis_open", "fail_closed": True, "degraded": True, "cacheable": False}, "GET", True),
        ({"verdict": "block", "score": 1.0, "reason": "redis_degraded_blocklist", "fail_closed": True, "degraded": True, "cacheable": False}, "POST", True),
        ({"verdict": "block", "score": 1.0, "reason": "redis_open", "fail_closed": True, "degraded": True, "cacheable": False}, "CONNECT", False),
        ({"verdict": "allow", "score": 0.0, "reason": "triton_timeout", "degraded": True, "cacheable": False}, "GET", False),
        ({"verdict": "block", "score": 1.0, "reason": "blocklisted", "block_html": "<p>policy</p>"}, "GET", False),
    ],
    ids=["redis-open", "redis-blocklist", "connect", "fail-open-allow", "policy-block"],
)
def test_only_fail_closed_outage_blocks_get_the_page(body, method, expect_page, stub_tokens) -> None:
    from sidecar.app import classifier_routes

    identity = auth_mod.Identity(tenant_id="global", user_id="tester", claims={})
    out = classifier_routes._with_check_unavailable_page(
        JSONResponse(content=body), url="http://x.example/", identity=identity, jwt_raw=None, method=method
    )
    import json

    got = json.loads(out.body)
    if expect_page:
        assert REASON_EN["degraded"] in html.unescape(got["block_html"])
        assert got["verdict"] == "block" and got["fail_closed"] is True
    else:
        assert got == body
