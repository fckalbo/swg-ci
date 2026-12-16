"""W2-P review round: appeal origin, token binding, RBI, CSP, URL storage."""

from __future__ import annotations

import html as htmllib
import re
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import appeals as appeals_mod
from sidecar.app import classifier as classifier_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.appeal_tokens import generate_csrf_token, issue_appeal_token
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_appeals_and_block_html import fake_appeals_store
from sidecar.tests.test_logs_api import _patch_lifespan_deps


@pytest.fixture
def appeal_env(monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    gateway = "https://gw-appeal.test"
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", gateway)
    blocked = "https://blocked.example.com/secret/path?q=oauth=1&frag=x"
    canonical = "https://blocked.example.com/secret/path"
    html = classifier_mod.build_block_page_html(blocked, "t-acme", "alice", "")
    appeal_token = re.search(r'name="appeal_token" value="([^"]+)"', html).group(1)
    csrf_token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    hidden_url = re.search(r'name="url" value="([^"]+)"', html).group(1)
    return {
        "gateway": gateway,
        "blocked": blocked,
        "canonical": canonical,
        "hidden_url": hidden_url,
        "appeal_token": appeal_token,
        "csrf_token": csrf_token,
        "store": fake_appeals_store,
    }


def _post_appeal(env: dict, *, origin: str, appeal_token: str | None = None, url: str | None = None):
    with TestClient(app_main.app) as client:
        return client.post(
            "/appeal",
            data={
                "url": url or env["hidden_url"],
                "appeal_token": appeal_token or env["appeal_token"],
                "csrf_token": env["csrf_token"],
                "reason": "please review",
            },
            headers={"Origin": origin},
        )


def test_appeal_accepts_blocked_site_origin_with_appeal_base_url(appeal_env) -> None:
    r = _post_appeal(appeal_env, origin="https://blocked.example.com")
    assert r.status_code == 200, r.text


def test_appeal_accepts_gateway_origin_with_appeal_base_url(appeal_env) -> None:
    r = _post_appeal(appeal_env, origin=appeal_env["gateway"])
    assert r.status_code == 200, r.text


def test_appeal_rejects_third_party_origin(appeal_env) -> None:
    r = _post_appeal(appeal_env, origin="https://evil.attacker.test")
    assert r.status_code == 403, r.text


def test_appeal_rejects_replayed_token(appeal_env) -> None:
    from sidecar.app.auth import get_tenant_key

    r1 = _post_appeal(appeal_env, origin="https://blocked.example.com")
    assert r1.status_code == 200, r1.text
    who = appeals_mod._appeal_rate_limit_who("alice", "testclient")
    rl_key = get_tenant_key(f"{appeals_mod.APPEAL_RATE_PREFIX}{who}", tenant_id="t-acme")
    del database_mod.redis_client.kv[rl_key]
    r2 = _post_appeal(appeal_env, origin="https://blocked.example.com")
    assert r2.status_code == 401, r2.text


def test_appeal_rejects_token_for_another_url(appeal_env, jwt_key_paths) -> None:
    other = "https://other.example.com/path"
    csrf = generate_csrf_token()
    tok = issue_appeal_token(tenant_id="t-acme", user_id="alice", url=other, csrf_token=csrf)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal",
            data={"url": appeal_env["hidden_url"], "appeal_token": tok, "csrf_token": csrf, "reason": "x"},
            headers={"Origin": "https://blocked.example.com"},
        )
    assert r.status_code == 401, r.text


def test_appeal_stores_url_without_query_or_fragment(appeal_env) -> None:
    r = _post_appeal(appeal_env, origin="https://blocked.example.com")
    assert r.status_code == 200, r.text
    stored = appeal_env["store"].docs[-1]["url"]
    assert stored == appeal_env["canonical"]
    assert "?" not in stored
    assert "#" not in stored


def test_block_page_has_csp_meta(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    html = classifier_mod.build_block_page_html("https://blocked.example/", "t1", "u1", "")
    assert 'http-equiv="Content-Security-Policy"' in html
    assert "form-action" in html
    # The directive itself, read from the meta tag's (HTML-escaped) content attribute.
    metas = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)"', html)
    assert len(metas) == 1, metas
    directives = [d.strip() for d in htmllib.unescape(metas[0]).split(";")]
    assert "frame-ancestors 'none'" in directives, directives


@pytest.mark.parametrize(
    "base,show_rbi,pack,rbi_avail,cache,expect_button",
    [
        ({"verdict": "block", "reason": "blocklisted"}, None, "business", None, True, True),
        ({"verdict": "block", "reason": "blocklisted", "rbi_available": False}, None, "business", None, False, False),
        ({"verdict": "block", "reason": "port not allowed"}, None, "business", None, True, False),
        ({"verdict": "block", "reason": "blocklisted"}, None, "community_lite", None, True, False),
        ({"verdict": "block", "reason": "blocklisted", "rbi_available": True}, True, "business", None, True, True),
        ({"verdict": "block", "reason": "blocklisted", "rbi_available": False}, True, "business", None, True, False),
    ],
)
def test_rbi_offer_matrix(
    monkeypatch: pytest.MonkeyPatch,
    base: dict,
    show_rbi,
    pack,
    rbi_avail,
    cache,
    expect_button,
    jwt_key_paths,
) -> None:
    from sidecar.app import block_page as bp
    from sidecar.app.auth import Identity

    monkeypatch.setattr(config_mod, "SWG_PACK_TYPE", pack)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 2)
    monkeypatch.setattr(bp, "_rbi_hop_configured", lambda: True)
    if cache is not None:
        bp.set_rbi_availability_cache(cache)
    out = bp._block_payload(
        base,
        url="https://evil.example/",
        identity=Identity(tenant_id="t1", user_id="u1", claims={}),
        jwt_raw=None,
    )
    html = out.get("block_html") or ""
    has = 'id="rbi-open"' in html
    assert has == expect_button
    if show_rbi is not None:
        direct = classifier_mod.build_block_page_html(
            "https://evil.example/", "t1", "u1", "", show_rbi=show_rbi
        )
        assert ("id=\"rbi-open\"" in direct) is bool(show_rbi)


def test_get_appeal_rate_limited(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    _patch_lifespan_deps(monkeypatch)
    rds = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    with TestClient(app_main.app) as client:
        for _ in range(25):
            r = client.get("/appeal", headers={"X-Forwarded-For": "203.0.113.50"})
            if r.status_code == 429:
                break
        else:
            pytest.fail("GET /appeal was not rate limited after many requests")