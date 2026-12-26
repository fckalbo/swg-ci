"""W10 A39 + E-54 + F3 (book B-139): cloud-app "accept risk" and actions are written to the admin trail.

- ``/admin/shadow-it/accept`` only pushed to a Redis list, though the dialog says the reason is written
  to Admin changes. It now writes one trail entry (``started`` before anything is stored, ``completed``
  after) naming the app, the template and the reason (capped at the body limit), by the signed-in user.
- ``/admin/shadow-it/action`` writes one trail entry too, and answers ``applied: false`` with
  ``state: recorded``: the Redis list it pushes to is read by nothing, so the choice is not enforced.
- F3: the operator was read from ``principal.sub``, which ``Identity`` lacks, so every row said
  "operator". It is the principal's ``user_id``.
- A request refused before the change (feature off, bad host, role) writes no row; when the trail cannot
  be written nothing is stored (503).
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import rbac
from sidecar.app.auth import Identity
from sidecar.app.modules import registry_loader
from sidecar.app.routes import shadow_it
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta

SOURCE = "203.0.113.11"
ADMIN = Identity(tenant_id="global", user_id="it-karim", claims={}, roles=["admin"])
REASON = "Finance shares quarter files with the external auditor"
ACCEPT_LIST = "shadow:accept_risk:global"
DELTA_LIST = "swg:shadow:policy_delta:global"


def _request() -> Request:
    return Request({"type": "http", "headers": [], "client": (SOURCE, 50123)})


@pytest.fixture
def trail(monkeypatch: pytest.MonkeyPatch) -> MemColl:
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    return coll


@pytest.fixture
def rds(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    fake = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", fake)
    monkeypatch.setattr(config_mod, "FF_SHADOW_IT_POLISH", True)
    return fake


async def _stored(rds: FakeRedis, key: str) -> list[dict]:
    return [json.loads(x) for x in await rds.lrange(key, 0, -1)]


def _spy_lpush(monkeypatch: pytest.MonkeyPatch, rds: FakeRedis, trail: MemColl) -> list[int]:
    seen: list[int] = []
    real = rds.lpush

    async def spy(key, *values):
        seen.append(len(trail.rows))
        return await real(key, *values)

    monkeypatch.setattr(rds, "lpush", spy)
    return seen


@pytest.mark.asyncio
async def test_accept_risk_writes_one_trail_entry_before_it_is_stored(trail, rds, monkeypatch) -> None:
    seen = _spy_lpush(monkeypatch, rds, trail)
    out = await shadow_it.accept_shadow_risk(
        body=shadow_it.AcceptRiskBody(host="Dropbox.com.", reason=f"  {REASON}  ", template="accept_risk"),
        request=_request(),
        principal=ADMIN,
    )

    assert out["accepted"] is True
    assert seen == [1], "the started row must exist before anything is stored"
    assert [r["action"] for r in trail.rows] == ["shadow_it_accept_risk", "shadow_it_accept_risk"]
    assert [r["details"]["state"] for r in trail.rows] == ["started", "completed"]
    for row in trail.rows:
        assert row["user_id"] == "it-karim"
        assert row["tenant_id"] == "global"
        assert row["details"]["source_ip"] == SOURCE
        assert row["details"]["host"] == "dropbox.com"
        assert row["details"]["template"] == "accept_risk"
        assert row["details"]["reason"] == REASON
    assert [e["operator"] for e in await _stored(rds, ACCEPT_LIST)] == ["it-karim"]


@pytest.mark.asyncio
async def test_accept_risk_reason_in_the_trail_is_capped_at_the_body_limit(trail, rds) -> None:
    limit = shadow_it.AcceptRiskBody.model_fields["reason"].metadata
    max_len = next(m.max_length for m in limit if getattr(m, "max_length", None))
    long_reason = "r" * max_len
    await shadow_it.accept_shadow_risk(
        body=shadow_it.AcceptRiskBody(host="dropbox.com", reason=long_reason),
        request=_request(),
        principal=ADMIN,
    )
    assert max_len == 2000
    assert all(len(r["details"]["reason"]) == max_len for r in trail.rows)


@pytest.mark.asyncio
async def test_action_writes_one_trail_entry_and_says_recorded_not_applied(trail, rds, monkeypatch) -> None:
    seen = _spy_lpush(monkeypatch, rds, trail)
    out = await shadow_it.shadow_it_action(
        body=shadow_it.ActionBody(host="dropbox.com", action="block", reason=REASON),
        request=_request(),
        principal=ADMIN,
    )

    # E-54: nothing reads the policy-delta list, so the answer never says the choice is applied.
    assert out["policy_delta"]["applied"] is False
    assert out["policy_delta"]["state"] == "recorded"
    assert seen and seen[0] == 1, "the started row must exist before anything is stored"
    assert [r["action"] for r in trail.rows] == ["shadow_it_action", "shadow_it_action"]
    assert [r["details"]["state"] for r in trail.rows] == ["started", "completed"]
    for row in trail.rows:
        assert row["user_id"] == "it-karim"
        assert row["details"]["source_ip"] == SOURCE
        assert row["details"]["host"] == "dropbox.com"
        assert row["details"]["action"] == "block"
        assert row["details"]["reason"] == REASON
    # F3: the stored entries name the signed-in user, not "operator".
    assert [e["operator"] for e in await _stored(rds, DELTA_LIST)] == ["it-karim"]
    assert out["audit"]["operator"] == "it-karim"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "call,ff,host,status",
    [
        ("accept", False, "dropbox.com", 503),
        ("accept", True, "nodot", 400),
        ("action", False, "dropbox.com", 503),
        ("action", True, "nodot", 422),
    ],
)
async def test_a_refused_request_writes_no_row(call, ff, host, status, trail, rds, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "FF_SHADOW_IT_POLISH", ff)
    with pytest.raises(HTTPException) as exc:
        if call == "accept":
            await shadow_it.accept_shadow_risk(
                body=shadow_it.AcceptRiskBody(host=host, reason=REASON), request=_request(), principal=ADMIN
            )
        else:
            await shadow_it.shadow_it_action(
                body=shadow_it.ActionBody(host=host, action="block", reason=REASON), request=_request(), principal=ADMIN
            )
    assert exc.value.status_code == status
    assert trail.rows == []
    assert await rds.lrange(ACCEPT_LIST, 0, -1) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("call", ["accept", "action"])
async def test_trail_down_stores_nothing(call, trail, rds, monkeypatch) -> None:
    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", AsyncMock(side_effect=RuntimeError("trail down")))
    with pytest.raises(HTTPException) as exc:
        if call == "accept":
            await shadow_it.accept_shadow_risk(
                body=shadow_it.AcceptRiskBody(host="dropbox.com", reason=REASON), request=_request(), principal=ADMIN
            )
        else:
            await shadow_it.shadow_it_action(
                body=shadow_it.ActionBody(host="dropbox.com", action="block", reason=REASON),
                request=_request(),
                principal=ADMIN,
            )
    assert exc.value.status_code == 503
    assert await rds.lrange(ACCEPT_LIST, 0, -1) == []
    assert await rds.lrange(DELTA_LIST, 0, -1) == []


@pytest.fixture
def auditor_client(monkeypatch: pytest.MonkeyPatch, trail, rds) -> TestClient:
    registry_loader.load_registry.cache_clear()
    monkeypatch.setenv("SWG_MODULES_ENABLED", "core,casb")
    app = FastAPI()
    app.include_router(shadow_it.router)
    who = Identity(tenant_id="global", user_id="ana-audit", claims={}, roles=["auditor"])
    app.dependency_overrides[rbac.get_admin_identity] = lambda: who
    yield TestClient(app, raise_server_exceptions=False)
    registry_loader.load_registry.cache_clear()


@pytest.mark.parametrize(
    "path,body",
    [
        ("/admin/shadow-it/accept", {"host": "dropbox.com", "reason": REASON}),
        ("/admin/shadow-it/action", {"host": "dropbox.com", "action": "block", "reason": REASON}),
    ],
)
def test_role_refused_request_writes_no_row(auditor_client: TestClient, trail: MemColl, path, body) -> None:
    resp = auditor_client.post(path, json=body)
    assert resp.status_code == 403, resp.text
    assert trail.rows == []
