"""D14: AI-only suspicion → warning page + "Continue" (doc 24, founder decision 2026-11-03)."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import warn_proceed
from sidecar.app.appeal_tokens import generate_csrf_token, issue_appeal_token
from sidecar.app.classifier_routes import _with_warn_page
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _mock_policy_batch, _override_identity, _patch_lifespan

URL = "https://warned.example/login?x=1"


def _public_pem() -> str:
    return auth_mod._load_jwt_public_key()


def _proceed_form(url: str = URL, *, user: str = "alice", ip: str = "") -> dict[str, str]:
    csrf = generate_csrf_token()
    token = warn_proceed.issue_proceed_token(tenant_id="t-acme", user_id=user, client_ip=ip, url=url, csrf_token=csrf)
    return {"action": "proceed", "url": url, "proceed_token": token, "csrf_token": csrf}


# ---------- token ----------


def test_proceed_token_round_trip(jwt_key_paths) -> None:
    f = _proceed_form(ip="10.0.0.5")
    got = warn_proceed.verify_proceed_token(
        f["proceed_token"], csrf_token=f["csrf_token"], url=URL, public_key_pem=_public_pem()
    )
    assert got == ("t-acme", "alice", "10.0.0.5")


@pytest.mark.parametrize("field", ["url", "csrf_token"])
def test_proceed_token_rejects_other_url_or_csrf(jwt_key_paths, field: str) -> None:
    f = _proceed_form()
    url, csrf = URL, f["csrf_token"]
    if field == "url":
        url = "https://other.example/login?x=1"
    else:
        csrf = "wrong"
    with pytest.raises(ValueError):
        warn_proceed.verify_proceed_token(f["proceed_token"], csrf_token=csrf, url=url, public_key_pem=_public_pem())


def test_proceed_token_rejects_forged_signature(jwt_key_paths) -> None:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = other.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    forged = jwt.encode(
        {"sub": "alice", "tenant_id": "t-acme", "url": URL, "csrf": "c", "typ": "proceed",
         "aud": config.JWT_AUDIENCE_APPEAL, "exp": 9999999999},
        pem,
        algorithm="RS256",
    )
    with pytest.raises(Exception):
        warn_proceed.verify_proceed_token(forged, csrf_token="c", url=URL, public_key_pem=_public_pem())


def test_proceed_token_rejects_expired(jwt_key_paths, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "APPEAL_TOKEN_TTL_SECONDS", -3600)
    f = _proceed_form()
    with pytest.raises(Exception):
        warn_proceed.verify_proceed_token(
            f["proceed_token"], csrf_token=f["csrf_token"], url=URL, public_key_pem=_public_pem()
        )


def test_appeal_token_is_not_a_proceed_token(jwt_key_paths) -> None:
    csrf = generate_csrf_token()
    token = issue_appeal_token(tenant_id="t-acme", user_id="alice", url=URL, csrf_token=csrf)
    with pytest.raises(ValueError, match="type"):
        warn_proceed.verify_proceed_token(token, csrf_token=csrf, url=URL, public_key_pem=_public_pem())


# ---------- proceed record: per user, per host ----------


async def test_proceed_is_per_user_and_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    await warn_proceed.record_proceed(tenant_id="t-acme", user_id="alice", url=URL)
    assert await warn_proceed.has_proceed(tenant_id="t-acme", user_id="alice", url="https://warned.example/other")
    assert not await warn_proceed.has_proceed(tenant_id="t-acme", user_id="bob", url=URL)
    assert not await warn_proceed.has_proceed(tenant_id="t-acme", user_id="alice", url="https://other.example/")
    assert not await warn_proceed.has_proceed(tenant_id="t-other", user_id="alice", url=URL)


async def test_anonymous_proceed_is_per_client_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    await warn_proceed.record_proceed(tenant_id="global", user_id="anonymous", url=URL, client_ip="10.0.0.5")
    assert await warn_proceed.has_proceed(tenant_id="global", user_id="anonymous", url=URL, client_ip="10.0.0.5")
    assert not await warn_proceed.has_proceed(tenant_id="global", user_id="anonymous", url=URL, client_ip="10.0.0.6")


async def test_proceed_ignored_when_ai_only_action_block(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    await warn_proceed.record_proceed(tenant_id="t-acme", user_id="alice", url=URL)
    monkeypatch.setattr(config, "AI_ONLY_ACTION", "block")
    assert not await warn_proceed.has_proceed(tenant_id="t-acme", user_id="alice", url=URL)


# ---------- POST /appeal action=proceed ----------


def _proceed_client(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    from sidecar.tests.test_logs_api import _patch_lifespan_deps

    _patch_lifespan_deps(monkeypatch)
    rds = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", rds)
    return rds


def test_appeal_proceed_records_choice_and_redirects(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    rds = _proceed_client(monkeypatch)
    with TestClient(app_main.app) as client:
        r = client.post(
            "/appeal", data=_proceed_form(), headers={"Origin": "https://warned.example"}, follow_redirects=False
        )
    assert r.status_code == 303
    assert r.headers["location"] == URL
    assert r.headers["cache-control"] == "no-store"
    assert warn_proceed.proceed_key("t-acme", "alice", URL) in rds.kv


@pytest.mark.parametrize(
    ("mutate", "headers", "status"),
    [
        (lambda f: f.update(proceed_token="garbage"), {"Origin": "https://warned.example"}, 401),
        (lambda f: f.update(csrf_token="wrong"), {"Origin": "https://warned.example"}, 401),
        (lambda f: f.update(url="https://other.example/login?x=1"), {"Origin": "https://other.example"}, 401),
        (lambda f: None, {"Origin": "https://attacker.example"}, 403),
        (lambda f: None, {}, 403),
        (lambda f: f.update(url="javascript:alert(1)"), {"Origin": "https://warned.example"}, 422),
    ],
)
def test_appeal_proceed_rejects(monkeypatch: pytest.MonkeyPatch, jwt_key_paths, mutate, headers, status) -> None:
    rds = _proceed_client(monkeypatch)
    form = _proceed_form()
    mutate(form)
    with TestClient(app_main.app) as client:
        r = client.post("/appeal", data=form, headers=headers, follow_redirects=False)
    assert r.status_code == status
    assert not any(k.endswith("warned.example") or "warn_proceed" in k for k in rds.kv)


def test_appeal_proceed_accepts_appeal_vhost_origin(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    _proceed_client(monkeypatch)
    monkeypatch.setattr(config, "APPEAL_BASE_URL", "http://192.0.2.79")
    with TestClient(app_main.app) as client:
        r = client.post("/appeal", data=_proceed_form(), headers={"Origin": "http://192.0.2.79"}, follow_redirects=False)
    assert r.status_code == 303


# ---------- /classify order: lists → proceed → cache / AI ----------


def _cached_score(monkeypatch: pytest.MonkeyPatch, score: str = "0:0.999") -> None:
    async def rc(func, *args, **kwargs):
        if getattr(func, "__name__", "") == "get":
            return score
        return None

    monkeypatch.setattr(classifier, "_redis_call", rc)
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())


def test_classify_proceed_runs_before_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    _cached_score(monkeypatch)
    rds = database_mod.redis_client
    rds.kv[warn_proceed.proceed_key("global", "tester", URL)] = "1"
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": URL, "method": "GET"})
    body = r.json()
    assert body["verdict"] == "allow"
    assert body["reason"] == "warning_accepted"
    assert body["cacheable"] is False
    assert r.headers.get("X-Policy-Hit-Type") == "warning_accepted"


def test_classify_list_block_beats_proceed(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch, blocklisted=True)
    _cached_score(monkeypatch)
    database_mod.redis_client.kv[warn_proceed.proceed_key("global", "tester", URL)] = "1"
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": URL, "method": "GET"})
    assert r.json()["verdict"] == "block"


def test_classify_other_user_still_warned(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch)
    _cached_score(monkeypatch)
    database_mod.redis_client.kv[warn_proceed.proceed_key("global", "someone-else", URL)] = "1"
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": URL, "method": "GET"})
    assert r.json()["verdict"] == "warn"


# ---------- warning page is per user, attached after coalescing ----------


def _token_sub(block_html: str) -> str:
    import re

    tok = re.search(r'name="proceed_token" value="([^"]+)"', block_html).group(1)
    return jwt.decode(tok, options={"verify_signature": False})["sub"]


def test_warn_page_attached_per_user_after_coalesce(jwt_key_paths) -> None:
    shared = JSONResponse(content={"verdict": "warn", "score": 0.95, "cacheable": False}, headers={"X-Policy-Hit-Type": "cache_warn"})
    out = {}
    for user in ("alice", "bob"):
        ident = auth_mod.Identity(tenant_id="t-acme", user_id=user, claims={}, roles=[])
        res = _with_warn_page(shared, url=URL, identity=ident, jwt_raw=None, client_ip="10.0.0.5")
        assert res.headers["X-Policy-Hit-Type"] == "cache_warn"
        out[user] = json.loads(res.body)
    assert _token_sub(out["alice"]["block_html"]) == "alice"
    assert _token_sub(out["bob"]["block_html"]) == "bob"
    assert "block_html" not in json.loads(shared.body)


def test_non_warn_results_pass_through_unchanged() -> None:
    body = {"verdict": "allow", "score": 0.1}
    ident = auth_mod.Identity(tenant_id="global", user_id="u", claims={}, roles=[])
    assert _with_warn_page(body, url=URL, identity=ident, jwt_raw=None, client_ip=None) is body


def test_warn_page_escapes_url(jwt_key_paths) -> None:
    html = warn_proceed.build_warn_page_html('https://x.example/"><script>alert(1)</script>', "g", "u", "")
    assert "<script>alert(1)</script>" not in html


def test_tunnel_audit_keeps_warn(monkeypatch: pytest.MonkeyPatch) -> None:
    """CONNECT without inspection: Wasm allows the tunnel and audits "warn" — keep it, don't fold into allow."""
    from sidecar.app import classifier_routes

    _patch_lifespan(monkeypatch)

    async def _wasm_identity():
        return auth_mod.Identity(
            tenant_id="global",
            user_id="envoy-wasm",
            claims={},
            roles=["service"],
        )

    app_main.app.dependency_overrides[auth_mod.require_envoy_wasm_identity] = _wasm_identity
    audit = AsyncMock()
    monkeypatch.setattr(classifier_routes, "log_connect_tunnel_audit", audit)
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/audit/tunnel", json={"url": "https://warned.example:443", "verdict": "warn"})
        assert r.status_code == 200
        assert audit.await_args.kwargs["verdict"] == "warn"
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.require_envoy_wasm_identity, None)


# ---------- heavy_ai out of the decision path ----------


async def test_triage_mid_band_skips_heavy_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "HEAVY_AI_IN_DECISION", False)
    milvus = AsyncMock(return_value=0.6)
    heavy = AsyncMock(return_value=(0.9, 0.9))
    monkeypatch.setattr(classifier, "slow_path_milvus_only", milvus)
    monkeypatch.setattr(classifier, "slow_path_full_parallel", heavy)
    final, heavy_score, _, _ = await classifier._apply_edge_score_triage(0.994, URL, URL)
    assert (final, heavy_score) == (0.6, None)
    milvus.assert_awaited_once()
    heavy.assert_not_awaited()


async def test_triage_mid_band_uses_heavy_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "HEAVY_AI_IN_DECISION", True)
    heavy = AsyncMock(return_value=(0.65, 0.7))
    monkeypatch.setattr(classifier, "slow_path_full_parallel", heavy)
    final, heavy_score, _, _ = await classifier._apply_edge_score_triage(0.994, URL, URL)
    assert (final, heavy_score) == (0.65, 0.7)
    heavy.assert_awaited_once()
