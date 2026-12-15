"""W4-RO: GET /admin/endpoints/rollout — enrolled / refused / never_seen union."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from sidecar.app.pilot import admin_routes
from sidecar.app.util.timezone import utc_now


STATES = frozenset({"enrolled", "refused", "never_seen"})


@pytest.mark.asyncio
async def test_rollout_union_of_ad_enrolled_and_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.pilot import rollout

    now = utc_now()
    monkeypatch.setattr(
        rollout,
        "load_directory_computers",
        AsyncMock(
            return_value={
                "ok": True,
                "computers": [
                    {"name": "PC-AD-1", "dns_hostname": "pc-ad-1.corp.example", "ou": "OU=Laptops"},
                    {"name": "PC-AD-2", "dns_hostname": "pc-ad-2.corp.example", "ou": "OU=Desktops"},
                    {"name": "PC-AD-3", "dns_hostname": "pc-ad-3.corp.example", "ou": "OU=Laptops"},
                ],
            }
        ),
    )
    monkeypatch.setattr(
        rollout.store,
        "list_endpoints",
        AsyncMock(
            return_value=[
                {
                    "device_id": "d1",
                    "hostname": "pc-ad-1.corp.example",
                    "status": "active",
                    "last_heartbeat": now - timedelta(minutes=3),
                }
            ]
        ),
    )
    monkeypatch.setattr(
        rollout.store,
        "latest_refusals_by_hostname",
        AsyncMock(
            return_value={
                "pc-ad-2": {
                    "reason": "bad_code",
                    "ts": now - timedelta(minutes=10),
                    "hostname": "pc-ad-2",
                }
            }
        ),
    )

    body = await rollout.build_rollout_page(tenant_id="global", page=1, page_size=50)
    assert body["directory"]["ok"] is True
    assert "installing" not in repr(body).lower() or all(
        r.get("state") != "installing" for r in body["items"]
    )
    by_host = {r["hostname"]: r for r in body["items"]}
    assert by_host["pc-ad-1"]["state"] == "enrolled"
    assert by_host["pc-ad-1"].get("last_seen") is not None
    assert by_host["pc-ad-2"]["state"] == "refused"
    assert by_host["pc-ad-2"]["reason"] == "bad_code"
    assert by_host["pc-ad-3"]["state"] == "never_seen"
    for row in body["items"]:
        assert row["state"] in STATES


@pytest.mark.asyncio
async def test_rollout_directory_down_shows_only_enrolled_and_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sidecar.app.pilot import rollout

    now = utc_now()
    monkeypatch.setattr(
        rollout,
        "load_directory_computers",
        AsyncMock(return_value={"ok": False, "error": "directory_unreachable", "computers": []}),
    )
    monkeypatch.setattr(
        rollout.store,
        "list_endpoints",
        AsyncMock(
            return_value=[
                {
                    "device_id": "d9",
                    "hostname": "lone-enrolled",
                    "status": "active",
                    "last_heartbeat": now,
                }
            ]
        ),
    )
    monkeypatch.setattr(
        rollout.store,
        "latest_refusals_by_hostname",
        AsyncMock(
            return_value={
                "refused-only": {"reason": "no_seats", "ts": now, "hostname": "refused-only"}
            }
        ),
    )

    body = await rollout.build_rollout_page(tenant_id="global", page=1, page_size=50)
    assert body["directory"]["ok"] is False
    assert body["directory"].get("error")
    states = {r["state"] for r in body["items"]}
    assert "never_seen" not in states
    assert states <= {"enrolled", "refused"}
    # Missing directory must never be treated as "all enrolled".
    assert not any(r.get("assumed_enrolled") for r in body["items"])


@pytest.mark.asyncio
async def test_rollout_page_size_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.pilot import rollout

    computers = [
        {"name": f"PC-{i}", "dns_hostname": f"pc-{i}.corp", "ou": "OU=X"} for i in range(200)
    ]
    monkeypatch.setattr(
        rollout,
        "load_directory_computers",
        AsyncMock(return_value={"ok": True, "computers": computers}),
    )
    monkeypatch.setattr(rollout.store, "list_endpoints", AsyncMock(return_value=[]))
    monkeypatch.setattr(rollout.store, "latest_refusals_by_hostname", AsyncMock(return_value={}))

    body = await rollout.build_rollout_page(tenant_id="global", page=1, page_size=5000)
    assert len(body["items"]) <= rollout.ROLLOUT_MAX_PAGE_SIZE
    assert body["page_size"] <= rollout.ROLLOUT_MAX_PAGE_SIZE


@pytest.mark.asyncio
async def test_admin_rollout_route(monkeypatch: pytest.MonkeyPatch) -> None:
    assert hasattr(admin_routes, "endpoints_rollout")
    monkeypatch.setattr(
        admin_routes.rollout,
        "build_rollout_page",
        AsyncMock(
            return_value={
                "directory": {"ok": True},
                "items": [{"hostname": "pc-1", "state": "never_seen"}],
                "page": 1,
                "page_size": 50,
                "total": 1,
            }
        ),
    )
    principal = SimpleNamespace(user_id="admin", tenant_id="global", roles=["admin"])
    body = await admin_routes.endpoints_rollout(principal=principal, page=1, page_size=50)
    assert body["items"][0]["state"] == "never_seen"


@pytest.mark.asyncio
async def test_rollout_route_requires_admin() -> None:
    import inspect

    src = inspect.getsource(admin_routes.endpoints_rollout)
    assert 'require_role("admin")' in src or "require_role('admin')" in src


@pytest.mark.asyncio
async def test_rollout_ignores_expired_refusal_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    """P2: an idle expired refusal must not mark the PC refused in roll-out."""
    from sidecar.app.pilot import rollout, store as pilot_store
    from sidecar.tests.test_w4_ro_enroll_refusals import _FakeColl

    now = utc_now()
    refusal_coll = _FakeColl(
        [
            {
                "tenant_id": "global",
                "hostname": "pc-ad-expired",
                "reason": "bad_code",
                "ts": now - timedelta(days=40),
                "expires_at": now - timedelta(days=5),
                "source_ip": "10.213.2.2",
            }
        ]
    )
    monkeypatch.setattr(pilot_store, "_refusals_coll", lambda: refusal_coll, raising=False)
    monkeypatch.setattr(
        rollout,
        "load_directory_computers",
        AsyncMock(
            return_value={
                "ok": True,
                "computers": [
                    {
                        "name": "PC-AD-EXPIRED",
                        "dns_hostname": "pc-ad-expired.corp.example",
                        "ou": "OU=Laptops",
                    }
                ],
            }
        ),
    )
    monkeypatch.setattr(rollout.store, "list_endpoints", AsyncMock(return_value=[]))
    # Use the real reader (not a mock) so TTL filtering is exercised.
    monkeypatch.setattr(
        rollout.store,
        "latest_refusals_by_hostname",
        pilot_store.latest_refusals_by_hostname,
    )

    body = await rollout.build_rollout_page(tenant_id="global", page=1, page_size=50)
    by_host = {r["hostname"]: r for r in body["items"]}
    row = by_host.get("pc-ad-expired") or by_host.get("pc-ad-expired.corp.example")
    assert row is not None
    assert row["state"] == "never_seen"
    assert row.get("reason") in (None, "")


@pytest.mark.asyncio
async def test_no_installing_state_in_rollout_module() -> None:
    from sidecar.app.pilot import rollout
    import inspect

    src = inspect.getsource(rollout)
    assert "installing" not in src.lower()
