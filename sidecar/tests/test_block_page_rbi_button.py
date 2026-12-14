"""W2-P remote-browser button gating (F-058)."""

from __future__ import annotations

import pytest

from sidecar.app import classifier_io as cio
from sidecar.app import config as config_mod


@pytest.fixture
def stub_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    fn_globals = cio.build_block_page_html.__globals__
    monkeypatch.setitem(fn_globals, "generate_csrf_token", lambda: "CSRF")
    monkeypatch.setitem(
        fn_globals,
        "issue_appeal_token",
        lambda *, tenant_id, user_id, url, csrf_token: "TOKEN",
    )


def test_lite_edition_hides_rbi_button(stub_tokens, monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    from sidecar.app.auth import Identity

    monkeypatch.setattr(config_mod, "SWG_PACK_TYPE", "community_lite")
    out = cio._block_payload(
        {"verdict": "block", "reason": "blocklisted", "rbi_available": True},
        url="https://evil.example/",
        identity=Identity(tenant_id="t1", user_id="u1", claims={}),
        jwt_raw=None,
    )
    assert 'id="rbi-open"' not in (out.get("block_html") or "")


def test_builder_renders_rbi_only_when_show_rbi_true(stub_tokens, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_PACK_TYPE", "business")
    assert 'id="rbi-open"' not in cio.build_block_page_html("https://evil.example/", "t1", "u1", "", show_rbi=False)
    assert 'id="rbi-open"' in cio.build_block_page_html("https://evil.example/", "t1", "u1", "", show_rbi=True)


def test_block_payload_rbi_from_verdict(stub_tokens, monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    from sidecar.app import block_page as bp
    from sidecar.app.auth import Identity

    monkeypatch.setattr(config_mod, "SWG_PACK_TYPE", "business")
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 2)
    monkeypatch.setattr(bp, "_rbi_hop_configured", lambda: True)
    bp.set_rbi_availability_cache(True)
    out = cio._block_payload(
        {"verdict": "block", "score": 1.0, "reason": "blocklisted", "rbi_available": True},
        url="https://evil.example/",
        identity=Identity(tenant_id="t1", user_id="u1", claims={}),
        jwt_raw=None,
    )
    assert 'id="rbi-open"' in (out.get("block_html") or "")
    monkeypatch.setattr(config_mod, "SWG_PACK_TYPE", "community_lite")
    lite2 = cio._block_payload(
        {"verdict": "block", "reason": "blocklisted", "rbi_available": True},
        url="https://evil.example/",
        identity=Identity(tenant_id="t1", user_id="u1", claims={}),
        jwt_raw=None,
    )
    assert 'id="rbi-open"' not in (lite2.get("block_html") or "")