"""W2-P re-review: consume order, RBI probe, per-URL cap, CSP hash, GET appeal Redis."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import appeals as appeals_mod
from sidecar.app import block_page as bp
from sidecar.app import block_page_boot
from sidecar.app import classifier as classifier_mod
from sidecar.app import classifier_io as cio
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import Identity, get_tenant_key
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_appeals_and_block_html import _appeal_form_fields, _appeal_origin, fake_appeals_store
from sidecar.tests.test_logs_api import _patch_lifespan_deps

BLOCK_PAGE_SCRIPT_SHA256 = base64.b64encode(
    hashlib.sha256(block_page_boot.BLOCK_PAGE_BOOT_SCRIPT.encode("utf-8")).digest()
).decode("ascii")


@pytest.fixture
def appeal_env(monkeypatch: pytest.MonkeyPatch, fake_appeals_store, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(database_mod, "appeals_collection", fake_appeals_store)
    url = "https://blocked.example/path"
    return {"url": url, "origin": _appeal_origin(url), "store": fake_appeals_store}


def test_429_does_not_burn_appeal_token(appeal_env, monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    url = appeal_env["url"]
    form_first = _appeal_form_fields(url, tenant_id="t-acme", user_id="alice")
    with TestClient(app_main.app) as client:
        r1 = client.post("/appeal", data={**form_first, "reason": "a"}, headers={"Origin": appeal_env["origin"]})
        assert r1.status_code == 200, r1.text
        form_second = _appeal_form_fields(url, tenant_id="t-acme", user_id="alice")
        r2 = client.post("/appeal", data={**form_second, "reason": "b"}, headers={"Origin": appeal_env["origin"]})
        assert r2.status_code == 429, r2.text
        rds = database_mod.redis_client
        who = appeals_mod._appeal_rate_limit_who("alice", "testclient")
        rl_key = get_tenant_key(f"{appeals_mod.APPEAL_RATE_PREFIX}{who}", tenant_id="t-acme")
        del rds.kv[rl_key]
        r3 = client.post("/appeal", data={**form_second, "reason": "c"}, headers={"Origin": appeal_env["origin"]})
    assert r3.status_code == 200, r3.text


@pytest.mark.asyncio
async def test_parallel_appeal_posts_one_wins(appeal_env, monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    url = appeal_env["url"]
    form = _appeal_form_fields(url, tenant_id="t-acme", user_id="bob")
    origin = appeal_env["origin"]
    rds = database_mod.redis_client
    _orig_set = rds.set

    async def _set_allow_parallel_user_cap(key, value, nx=False, ex=None):
        key_s = str(key)
        if (
            nx
            and appeals_mod.APPEAL_RATE_PREFIX in key_s
            and ":get:" not in key_s
            and ":ip:" not in key_s
            and "url:" not in key_s
        ):
            return True
        return await _orig_set(key, value, nx=nx, ex=ex)

    monkeypatch.setattr(rds, "set", _set_allow_parallel_user_cap)

    transport = httpx.ASGITransport(app=app_main.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:

        async def _post():
            return await client.post(
                "/appeal",
                data={**form, "reason": "race"},
                headers={"Origin": origin},
            )

        r1, r2 = await asyncio.gather(_post(), _post())
    codes = sorted([r1.status_code, r2.status_code])
    assert codes == [200, 401] or codes == [401, 200]
    assert len(appeal_env["store"].docs) == 1


@pytest.mark.asyncio
async def test_block_payload_rbi_after_live_availability_probe(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    monkeypatch.setattr(config_mod, "SWG_PACK_TYPE", "business")
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 2)
    monkeypatch.setattr(bp, "_rbi_hop_configured", lambda: True)
    bp._RBI_AVAIL_CACHE["at"] = 0.0
    bp._RBI_AVAIL_CACHE["ok"] = None
    monkeypatch.setattr(cio, "is_rbi_available", AsyncMock(return_value=True))

    out = await bp.block_payload_async(
        {"verdict": "block", "reason": "blocklisted"},
        url="https://evil.example/",
        identity=Identity(tenant_id="t1", user_id="u1", claims={}),
        jwt_raw=None,
    )
    assert 'id="rbi-open"' in (out.get("block_html") or "")


def test_rbi_unavailable_hides_button(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    monkeypatch.setattr(config_mod, "SWG_PACK_TYPE", "business")
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 2)
    monkeypatch.setattr(bp, "_rbi_hop_configured", lambda: True)
    monkeypatch.setattr(cio, "is_rbi_available", AsyncMock(return_value=False))
    bp._RBI_AVAIL_CACHE["at"] = 0.0
    bp._RBI_AVAIL_CACHE["ok"] = None
    out = cio._block_payload(
        {"verdict": "block", "reason": "blocklisted"},
        url="https://evil.example/",
        identity=Identity(tenant_id="t1", user_id="u1", claims={}),
        jwt_raw=None,
    )
    assert 'id="rbi-open"' not in (out.get("block_html") or "")


@pytest.mark.asyncio
async def test_rbi_slow_probe_hides_button(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    async def _slow():
        await asyncio.sleep(2.0)
        return True

    monkeypatch.setattr(config_mod, "SWG_PACK_TYPE", "business")
    monkeypatch.setattr(config_mod, "RBI_MAX_SESSIONS", 2)
    monkeypatch.setattr(bp, "_rbi_hop_configured", lambda: True)
    monkeypatch.setattr(cio, "is_rbi_available", _slow)
    bp._RBI_AVAIL_CACHE["at"] = 0.0
    bp._RBI_AVAIL_CACHE["ok"] = None
    out = await bp.block_payload_async(
        {"verdict": "block", "reason": "blocklisted"},
        url="https://slow.example/",
        identity=Identity(tenant_id="t1", user_id="u1", claims={}),
        jwt_raw=None,
    )
    assert 'id="rbi-open"' not in (out.get("block_html") or "")


def test_appeal_per_url_daily_cap(appeal_env, monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    # Restored (W3-R1 r4, review P4): the per-URL day cap counts every submitter of the URL.
    monkeypatch.setattr(config_mod, "APPEAL_MAX_PER_URL_PER_DAY", 2)
    url = appeal_env["url"]
    with TestClient(app_main.app) as client:
        for i in range(2):
            form = _appeal_form_fields(url, tenant_id="t-acme", user_id=f"user{i}")
            r = client.post("/appeal", data={**form, "reason": "x"}, headers={"Origin": appeal_env["origin"]})
            assert r.status_code == 200, r.text
        form = _appeal_form_fields(url, tenant_id="t-acme", user_id="user2")
        r = client.post("/appeal", data={**form, "reason": "x"}, headers={"Origin": appeal_env["origin"]})
    assert r.status_code == 429


def test_appeal_daily_cap_per_source_and_identity(appeal_env, monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    # F-122 (part): one person at one address has a lower day cap for a URL than the URL itself,
    # so a single submitter cannot use up the URL's cap for everyone else.
    monkeypatch.setattr(config_mod, "APPEAL_MAX_PER_URL_PER_DAY", 50)
    monkeypatch.setattr(config_mod, "APPEAL_MAX_PER_SOURCE_URL_PER_DAY", 2, raising=False)
    url = appeal_env["url"]
    who = appeals_mod._appeal_rate_limit_who("same-user", "testclient")
    rl_key = get_tenant_key(f"{appeals_mod.APPEAL_RATE_PREFIX}{who}", tenant_id="t-acme")
    with TestClient(app_main.app) as client:
        for _ in range(2):
            form = _appeal_form_fields(url, tenant_id="t-acme", user_id="same-user")
            r = client.post("/appeal", data={**form, "reason": "x"}, headers={"Origin": appeal_env["origin"]})
            assert r.status_code == 200, r.text
            # Clear the 5-minute slot so this test measures the day caps only.
            database_mod.redis_client.kv.pop(rl_key, None)
        form = _appeal_form_fields(url, tenant_id="t-acme", user_id="same-user")
        r = client.post("/appeal", data={**form, "reason": "x"}, headers={"Origin": appeal_env["origin"]})
        assert r.status_code == 429
        form = _appeal_form_fields(url, tenant_id="t-acme", user_id="another-user")
        other = client.post("/appeal", data={**form, "reason": "x"}, headers={"Origin": appeal_env["origin"]})
    assert other.status_code == 200, other.text


def test_csp_script_hash_matches_boot_script(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    html = classifier_mod.build_block_page_html("https://blocked.example/", "t1", "u1", "")
    assert f"sha256-{BLOCK_PAGE_SCRIPT_SHA256}" in html
    m = re.search(r"<script>\s*([\s\S]*?)\s*</script>\s*</body>", html)
    assert m
    boot = m.group(1).strip()
    assert hashlib.sha256(boot.encode("utf-8")).digest() == hashlib.sha256(
        block_page_boot.BLOCK_PAGE_BOOT_SCRIPT.encode()
    ).digest()


def test_get_appeal_redis_down_returns_503(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    class _Broken(PolicyRedis):
        async def eval(self, *a, **k):
            raise ConnectionError("redis down")

    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", _Broken())
    with TestClient(app_main.app) as client:
        r = client.get("/appeal")
    assert r.status_code == 503