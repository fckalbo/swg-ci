"""W3-R1 round 3: the filter's redirect loads Preparing, cross-origin status poll, poll key, atomic redeem.

- P0: the proxy filter answers an RBI verdict with ``302 Location: redirect_url`` and ignores
  ``block_html``. The exact ``redirect_url`` the classify answer carries must load the Preparing
  page (200), so it carries ``?poll_token=``; only that page GET reads the query.
- P0 (round 3, superseded by r4 ruling b): the page and its poll now share one origin; no CORS.
- P2: no poll token without real secret material (``JWT_SECRET_KEY`` or the PEM).
- P3: the ticket is redeemed by one atomic Redis operation.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import time
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import BackgroundTasks
from fastapi.testclient import TestClient

from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import jwt_tokens as jwt_tokens_mod
from sidecar.app import main as app_main
from sidecar.app import rbi_service
from sidecar.app.auth import Identity
from sidecar.app.data_plane_guard import data_plane_path_allowed
from sidecar.app.models import ClassifyRequest
from sidecar.app.policy import deps as policy_deps
from sidecar.app.policy import repository
from sidecar.app.policy.service import PolicyService
from sidecar.app.rbi import engine as rbi_engine
from sidecar.tests.fake_rbi_mongo import FakeRbiMongoStore
from sidecar.tests.test_admin_routes_coverage import PolicyRedis

DATA = "10.0.0.79"
PAGE_ORIGIN = f"http://{DATA}"
REQUESTER_IP = "10.0.0.8"


@pytest.fixture
def r3_env(monkeypatch: pytest.MonkeyPatch, jwt_key_paths):
    store = FakeRbiMongoStore()
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", store)
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(config_mod, "APPEAL_BASE_URL", PAGE_ORIGIN)
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "SAAS_RBI_MINUTES", 15)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 4)
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS_PER_USER", 2)
    monkeypatch.setattr(rbi_service, "is_rbi_available", AsyncMock(return_value=True))
    monkeypatch.setattr(rbi_service, "find_active_session_for_user", AsyncMock(return_value=None))
    monkeypatch.setattr(rbi_service, "RBI_LAUNCH_IDLE_CANCEL_SEC", 30)
    return store, redis


def _open_returning(sid: str):
    async def _open(*_a, **_k):
        await asyncio.sleep(0.01)
        return {
            "rbi_session_id": sid,
            "kasm_id": sid,
            "connect_url": f"https://hop.example/s/{sid}/?t=ticket-{sid}",
            "reused": False,
            "engine": "goblin",
            "user_key": "global:alice",
        }

    return _open


async def _begin(user: str = "alice", ip: str = REQUESTER_IP) -> dict:
    return await rbi_service.begin_saas_rbi_launch(
        url="https://risky.example/",
        user_id=user,
        tenant_id="global",
        client_ip=ip,
    )


def _status_path(launch_id: str) -> str:
    return f"/appeal/rbi/launch/{launch_id}/status"


# ---------- P0: the filter's 302 target loads the Preparing page ----------


@pytest.mark.asyncio
async def test_classify_redirect_url_loads_preparing_page(
    monkeypatch: pytest.MonkeyPatch, r3_env
) -> None:
    """The exact ``redirect_url`` the classify answer gives the filter loads Preparing (200, not 401)."""
    policy_deps.set_classifier_facade(classifier)
    monkeypatch.setattr(rbi_engine, "open_for_user", _open_returning("gbl_r3page00000001"))
    monkeypatch.setattr(config_mod, "DLP_SAAS_RBI_HOSTS", frozenset({"chatgpt.com"}))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())

    async def _passthrough(fn, *args, **kwargs):
        return await fn(*args, **kwargs)

    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))

    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        return repository.PolicyRedisBatch(
            domain_blocklisted=False, domain_whitelisted=False, override=None
        )

    monkeypatch.setattr(repository.PolicyRedisBatch, "load", classmethod(_load))

    url = "https://chatgpt.com/c/1"
    decision = await PolicyService.evaluate_preamble(
        url=url,
        safe_url=classifier.sanitize_url_for_logging(url),
        method="GET",
        ja3_hash="",
        user_id="alice",
        peer_ip=REQUESTER_IP,
        identity=Identity(tenant_id="global", user_id="alice", claims={}, roles=[]),
        classify_request=ClassifyRequest(url=url, method="GET"),
        background_tasks=BackgroundTasks(),
        _timing=None,
    )
    assert decision.response["verdict"] == "rbi"
    redirect_url = decision.response["redirect_url"]
    parsed = urlparse(redirect_url)
    assert parsed.path.startswith("/appeal/rbi/launch/")
    assert parse_qs(parsed.query).get("poll_token"), "redirect_url must carry the poll token"

    # What the browser does with the filter's 302: a plain GET of that URL, no extra header.
    client = TestClient(app_main.app, client=(REQUESTER_IP, 50000))
    page = client.get(f"{parsed.path}?{parsed.query}", follow_redirects=False)
    assert page.status_code == 200, page.text
    assert "Preparing" in page.text or "safe browser" in page.text.lower()
    assert page.headers.get("referrer-policy") == "no-referrer"
    assert "no-store" in (page.headers.get("cache-control") or "")

    # Another address with the same URL still gets nothing (token bound to the requester IP).
    # r4 ruling h: the same 404 as an unknown launch (no existence oracle; was 401).
    other = TestClient(app_main.app, client=("10.0.0.99", 50000))
    assert other.get(f"{parsed.path}?{parsed.query}", follow_redirects=False).status_code == 404


@pytest.mark.asyncio
async def test_status_poll_ignores_query_token(monkeypatch: pytest.MonkeyPatch, r3_env) -> None:
    """The status poll reads the token from the header only; a query token neither arms nor redeems."""
    monkeypatch.setattr(rbi_engine, "open_for_user", _open_returning("gbl_r3query0000001"))
    handoff = await _begin()
    launch_id = handoff["launch_id"]
    token = handoff["poll_token"]

    client = TestClient(app_main.app, client=(REQUESTER_IP, 50000))
    r = client.get(_status_path(launch_id), params={"poll_token": token})
    # r4 ruling h: an unauthorised poll is the uniform 404 (was 200 "preparing").
    assert r.status_code == 404
    assert not r.json().get("connect_url")
    doc = await rbi_service._launch_store_get(launch_id)
    assert doc is not None
    assert doc.get("last_poll_at") is None, "query token on /status must not arm the launch"

    r2 = client.get(_status_path(launch_id), headers={rbi_service.RBI_POLL_TOKEN_HEADER: token})
    assert r2.status_code == 200
    doc2 = await rbi_service._launch_store_get(launch_id)
    assert doc2 is not None and doc2.get("last_poll_at"), "header token arms the launch"


# ---------- r4 ruling b: one origin per box; the round-3 CORS poll is gone ----------
# The round-3 CORS tests (preflight answered, exact-origin Access-Control-Allow-Origin, the :8443 to
# :80 fetch fallback in the page script) are replaced by their opposites: the CTO removed the
# cross-origin poll (page and poll share one origin). Same-origin polling and the quiet stop are
# covered in test_w3_r1_r4_real_address_one_origin.py.


def test_data_plane_allows_no_options() -> None:
    for port in (8002, 8001, None):
        for path in (
            "/appeal/rbi/launch/abcdef0123456789/status",
            "/appeal",
            "/appeal/rbi/sessions",
            "/appeal/rbi/launch/abcdef0123456789",
            "/appeal/rbi/launch/x/status/extra",
            "/admin/network/client-gateway",
            "/",
        ):
            assert data_plane_path_allowed("OPTIONS", path, port) is False, (port, path)


@pytest.mark.asyncio
async def test_status_poll_sends_no_cors_headers_for_any_origin(
    monkeypatch: pytest.MonkeyPatch, r3_env
) -> None:
    monkeypatch.setattr(rbi_engine, "open_for_user", _open_returning("gbl_r3cors00000001"))
    handoff = await _begin()
    launch_id = handoff["launch_id"]
    token = handoff["poll_token"]
    header = rbi_service.RBI_POLL_TOKEN_HEADER
    client = TestClient(app_main.app, base_url="https://testserver:8002", client=(REQUESTER_IP, 50000))
    for origin in (PAGE_ORIGIN, "http://evil.example", f"https://{DATA}", "null"):
        pre = client.options(
            _status_path(launch_id),
            headers={"Origin": origin, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": header},
        )
        assert pre.status_code == 404, origin
        got = client.get(_status_path(launch_id), headers={"Origin": origin, header: token})
        assert got.status_code == 200, (origin, got.text)
        assert not [k for k in got.headers if k.lower().startswith("access-control-")], origin
    assert client.options("/appeal", headers={"Origin": PAGE_ORIGIN}).status_code == 404
    assert client.options(f"/appeal/rbi/launch/{launch_id}", headers={"Origin": PAGE_ORIGIN}).status_code == 404


# ---------- P2: poll key from real secret material only ----------


def _no_key_material(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.setattr(config_mod, "JWT_SECRET_KEY", "")
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "absent-private.pem"))
    jwt_tokens_mod._load_jwt_private_key.cache_clear()


@pytest.mark.asyncio
async def test_no_secret_material_refuses_launch_and_logs_once(
    monkeypatch: pytest.MonkeyPatch, r3_env, tmp_path, caplog: pytest.LogCaptureFixture
) -> None:
    _store, redis = r3_env
    _no_key_material(monkeypatch, tmp_path)
    monkeypatch.setattr(rbi_service, "_POLL_KEY_REFUSAL_LOGGED", False, raising=False)
    opened: list[str] = []

    async def _open(*_a, **_k):
        opened.append("x")
        return {}

    monkeypatch.setattr(rbi_engine, "open_for_user", _open)
    caplog.set_level(logging.ERROR, logger=rbi_service.logger.name)
    first = await _begin()
    second = await _begin(user="bob")
    for h in (first, second):
        assert h.get("status") == "create_failed", h
        assert not h.get("poll_token"), h
        assert not h.get("redirect_url"), h
        assert not h.get("preparing_html"), h
    assert not [k for k in redis.kv if str(k).startswith("swg:rbi:launch:")]
    await asyncio.sleep(0.05)
    assert not opened
    refusals = [r for r in caplog.records if r.levelno >= logging.ERROR and "poll" in r.getMessage().lower()]
    assert len(refusals) == 1, [r.getMessage() for r in caplog.records]
    with pytest.raises(RuntimeError):
        rbi_service.mint_rbi_poll_token(launch_id="x", user_id="alice", client_ip=REQUESTER_IP)


def _legacy_public_key() -> bytes:
    material = (getattr(config_mod, "JWT_AUDIENCE_APPEAL", None) or "appeal").encode("utf-8")
    return hashlib.sha256(b"amastan-rbi-poll-v1\0" + material).digest()


def _sign(key: bytes, *, launch_id: str, user: str, ip: str) -> str:
    body = "|".join(["v1", launch_id, user, ip, "", str(int(time.time()) + 120), "00ff00ff00ff00ff"])
    sig = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{body}:{sig}".encode("utf-8")).decode("ascii").rstrip("=")


def test_token_forged_with_public_string_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    _no_key_material(monkeypatch, tmp_path)
    forged = _sign(_legacy_public_key(), launch_id="lid", user="alice", ip=REQUESTER_IP)
    assert (
        rbi_service.verify_rbi_poll_token(
            forged, launch_id="lid", user_id="alice", client_ip=REQUESTER_IP, request_client_ip=REQUESTER_IP
        )
        is False
    )


def test_poll_key_is_derived_not_the_signing_secret(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    secret = "unit-test-only-secret-material"
    monkeypatch.setattr(config_mod, "JWT_SECRET_KEY", secret)
    key = rbi_service._poll_signing_key()
    assert key and len(key) == 32
    assert key not in (secret.encode(), hashlib.sha256(secret.encode()).digest())
    # A token signed with the raw secret itself is not a poll token.
    raw = _sign(secret.encode(), launch_id="lid", user="alice", ip=REQUESTER_IP)
    assert (
        rbi_service.verify_rbi_poll_token(
            raw, launch_id="lid", user_id="alice", client_ip=REQUESTER_IP, request_client_ip=REQUESTER_IP
        )
        is False
    )
    good = rbi_service.mint_rbi_poll_token(launch_id="lid", user_id="alice", client_ip=REQUESTER_IP)
    assert rbi_service.verify_rbi_poll_token(
        good, launch_id="lid", user_id="alice", client_ip=REQUESTER_IP, request_client_ip=REQUESTER_IP
    )


# ---------- P3: atomic redeem ----------


@pytest.mark.asyncio
async def test_two_concurrent_valid_polls_redeem_once(monkeypatch: pytest.MonkeyPatch, r3_env) -> None:
    _store, redis = r3_env
    monkeypatch.setattr(rbi_engine, "open_for_user", _open_returning("gbl_r3race00000001"))
    handoff = await _begin()
    launch_id = handoff["launch_id"]
    token = handoff["poll_token"]

    first = await rbi_service.saas_rbi_launch_status(launch_id, poll_token=token, client_ip=REQUESTER_IP)
    assert first is not None and not first.get("connect_url")
    for _ in range(100):
        doc = await rbi_service._launch_store_get(launch_id)
        if doc and doc.get("status") == "ready":
            break
        await asyncio.sleep(0.02)
    else:
        pytest.fail("launch never became ready")

    # Real Redis round trips yield; make the fake yield after every read too.
    orig_get = redis.get

    async def _yielding_get(key):
        value = await orig_get(key)
        await asyncio.sleep(0)
        return value

    monkeypatch.setattr(redis, "get", _yielding_get)
    a, b = await asyncio.gather(
        rbi_service.saas_rbi_launch_status(launch_id, poll_token=token, client_ip=REQUESTER_IP),
        rbi_service.saas_rbi_launch_status(launch_id, poll_token=token, client_ip=REQUESTER_IP),
    )
    winners = [x for x in (a, b) if x and x.get("connect_url")]
    assert len(winners) == 1, (a, b)
    assert winners[0]["connect_url"] == "https://hop.example/s/gbl_r3race00000001/?t=ticket-gbl_r3race00000001"
    again = await rbi_service.saas_rbi_launch_status(launch_id, poll_token=token, client_ip=REQUESTER_IP)
    assert again is not None and not again.get("connect_url")
    assert again.get("status") == "ready"
