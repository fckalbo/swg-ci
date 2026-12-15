"""W4-RO: GET /admin/endpoints/enrollment-codes — list without plaintext or hash."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from sidecar.app.pilot import admin_routes
from sidecar.app.pilot import store as pilot_store
from sidecar.app.util.timezone import utc_now


class _FakeCursor:
    def __init__(self, rows: list[dict]) -> None:
        self._rows = [dict(r) for r in rows]

    def sort(self, *_args, **_kwargs):
        return self

    def __aiter__(self):
        async def _gen():
            for row in self._rows:
                yield dict(row)

        return _gen()


class _FakeColl:
    def __init__(self, docs: list[dict]) -> None:
        self.docs = [dict(d) for d in docs]

    def find(self, query: dict):
        out = []
        for d in self.docs:
            ok = True
            for k, v in query.items():
                if d.get(k) != v:
                    ok = False
                    break
            if ok:
                out.append(d)
        return _FakeCursor(out)


REQUIRED_FIELDS = ("code_id", "created_by", "created_at", "uses", "max_uses", "expires_at", "revoked", "state")
FORBIDDEN_FIELDS = ("code", "code_hash", "raw_code", "plaintext")
STATES = frozenset({"active", "expired", "used_up", "revoked"})


@pytest.mark.asyncio
async def test_list_enrollment_codes_shape_and_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    now = utc_now()
    docs = [
        {
            "code_id": "c-active",
            "code_hash": "abc123hash",
            "tenant_id": "global",
            "created_by": "admin@example",
            "created_at": now - timedelta(minutes=5),
            "uses": 2,
            "max_uses": 10,
            "expires_at": now + timedelta(hours=2),
            "revoked": False,
        },
        {
            "code_id": "c-expired",
            "code_hash": "def456hash",
            "tenant_id": "global",
            "created_by": "admin@example",
            "created_at": now - timedelta(days=2),
            "uses": 0,
            "max_uses": 1,
            "expires_at": now - timedelta(hours=1),
            "revoked": False,
        },
        {
            "code_id": "c-used",
            "code_hash": "ghi789hash",
            "tenant_id": "global",
            "created_by": "admin@example",
            "created_at": now - timedelta(hours=1),
            "uses": 5,
            "max_uses": 5,
            "expires_at": now + timedelta(hours=1),
            "revoked": False,
        },
        {
            "code_id": "c-revoked",
            "code_hash": "jkl000hash",
            "tenant_id": "global",
            "created_by": "admin@example",
            "created_at": now - timedelta(hours=3),
            "uses": 0,
            "max_uses": 100,
            "expires_at": now + timedelta(days=1),
            "revoked": True,
        },
    ]
    monkeypatch.setattr(pilot_store, "_codes_coll", lambda: _FakeColl(docs))

    items = await pilot_store.list_enrollment_codes(tenant_id="global")
    assert len(items) == 4
    by_id = {i["code_id"]: i for i in items}
    assert by_id["c-active"]["state"] == "active"
    assert by_id["c-expired"]["state"] == "expired"
    assert by_id["c-used"]["state"] == "used_up"
    assert by_id["c-revoked"]["state"] == "revoked"
    for item in items:
        for f in REQUIRED_FIELDS:
            assert f in item, f
        for f in FORBIDDEN_FIELDS:
            assert f not in item, f
        assert item["state"] in STATES
        assert "abc123hash" not in repr(item)
        assert "def456hash" not in repr(item)


@pytest.mark.asyncio
async def test_admin_list_enrollment_codes_route(monkeypatch: pytest.MonkeyPatch) -> None:
    assert hasattr(admin_routes, "list_enrollment_codes")
    monkeypatch.setattr(
        admin_routes.store,
        "list_enrollment_codes",
        AsyncMock(
            return_value=[
                {
                    "code_id": "c1",
                    "created_by": "admin",
                    "created_at": utc_now().isoformat(),
                    "uses": 0,
                    "max_uses": 1,
                    "expires_at": (utc_now() + timedelta(hours=1)).isoformat(),
                    "revoked": False,
                    "state": "active",
                }
            ]
        ),
    )
    principal = SimpleNamespace(user_id="admin", tenant_id="global", roles=["admin"])
    body = await admin_routes.list_enrollment_codes(principal=principal)
    assert "items" in body
    assert body["items"][0]["code_id"] == "c1"
    assert "code" not in body["items"][0]
    assert "code_hash" not in body["items"][0]


@pytest.mark.asyncio
async def test_list_enrollment_codes_requires_admin_role_in_source() -> None:
    """The list route must use require_role('admin'), same as create."""
    import inspect

    src = inspect.getsource(admin_routes.list_enrollment_codes)
    assert 'require_role("admin")' in src or "require_role('admin')" in src


@pytest.mark.asyncio
async def test_list_enrollment_codes_503_when_store_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pilot_store, "_codes_coll", lambda: None)
    with pytest.raises(RuntimeError):
        await pilot_store.list_enrollment_codes(tenant_id="global")
    monkeypatch.setattr(
        admin_routes.store,
        "list_enrollment_codes",
        AsyncMock(side_effect=RuntimeError("MongoDB not available")),
    )
    principal = SimpleNamespace(user_id="admin", tenant_id="global", roles=["admin"])
    with pytest.raises(HTTPException) as exc:
        await admin_routes.list_enrollment_codes(principal=principal)
    assert exc.value.status_code == 503
