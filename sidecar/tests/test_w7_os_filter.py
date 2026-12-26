"""W7-LINUX row 24 round 2: the Computers list filters by operating system on the server.

``GET /admin/endpoints?os=`` takes one of windows | linux | macos | unknown and matches the PC's
normalised OS exactly, over every PC of the view (the list pages on the server, C-06). The rule is
the console's (``ComputersFleetPage.jsx`` ``osLabel``): "windows" or "linux" anywhere in the
reported value (the alert rule of ``browser_catalog/reachability.py``), "darwin" or "macos" for
macOS; anything else, or nothing, is unknown.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from sidecar.app.auth import Identity
from sidecar.app.pilot import fleet_health

NOW = datetime.now(timezone.utc)
ADMIN = Identity(tenant_id="global", user_id="karim", claims={}, roles=["admin"])


@pytest.mark.parametrize(
    ("reported", "family"),
    [
        ("windows", "windows"),
        ("Windows 11", "windows"),
        ("linux", "linux"),
        ("Linux", "linux"),
        ("darwin", "macos"),
        ("macOS 14", "macos"),
        ("freebsd", "unknown"),
        ("android", "unknown"),
        ("", "unknown"),
        (None, "unknown"),
    ],
)
def test_os_family_vectors(reported: Any, family: str) -> None:
    assert fleet_health.os_family({"os": reported}) == family


def test_os_family_falls_back_to_heartbeat_telemetry() -> None:
    assert fleet_health.os_family({"os": "", "telemetry": {"os": "linux"}}) == "linux"
    assert fleet_health.os_family({"telemetry": None}) == "unknown"


def test_os_filters_are_the_four_families() -> None:
    assert fleet_health.OS_FILTERS == frozenset({"windows", "linux", "macos", "unknown"})


def _docs() -> list[dict[str, Any]]:
    rows = [("WIN-1", "windows"), ("WIN-2", "Windows 11"), ("LNX-1", "linux"), ("MAC-1", "darwin"),
            ("BSD-1", "freebsd"), ("NONE-1", None)]
    out = []
    for i, (host, os_name) in enumerate(rows):
        doc: dict[str, Any] = {
            "device_id": f"dev-{host}",
            "hostname": host,
            "tenant_id": "global",
            "status": "active",
            "last_heartbeat": NOW - timedelta(minutes=i),
            "telemetry": {"proxy_ok": True, "ca_ok": True},
            "desired_state_ack": {"proxy_ok": True},
        }
        if os_name is not None:
            doc["os"] = os_name
        out.append(doc)
    return out


@pytest.fixture
def fleet(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    from sidecar.app.pilot import admin_routes, store

    docs = _docs()

    async def _list(*, tenant_id: str, skip: int = 0, limit: int = 100, status: str = "all"):
        rows = [dict(d) for d in docs if status in ("live", "all")]
        rows.sort(key=lambda d: d["last_heartbeat"], reverse=True)
        return rows[skip : skip + limit]

    ctx = SimpleNamespace(
        payload=SimpleNamespace(max_endpoints=500), status=SimpleNamespace(value="valid"), is_valid=True, message=""
    )
    monkeypatch.setattr(store, "list_endpoints", _list)
    monkeypatch.setattr(store, "count_active_endpoints", AsyncMock(return_value=len(docs)))
    monkeypatch.setattr(admin_routes, "resolve_license_context", AsyncMock(return_value=ctx))
    monkeypatch.setattr(admin_routes, "_ad_names_by_host", AsyncMock(return_value={}))
    monkeypatch.setattr(
        "sidecar.app.certificates.load_trust_material", lambda: {"ca_fingerprint": "", "ca_cert_pem": ""}
    )
    return docs


async def _list_endpoints(**kw: Any) -> dict[str, Any]:
    from sidecar.app.pilot import admin_routes

    args: dict[str, Any] = {
        "skip": 0, "limit": 100, "status": "live", "q": "", "health": "", "order": "heartbeat", "principal": ADMIN,
    }
    args.update(kw)
    return await admin_routes.list_endpoints(**args)


@pytest.mark.parametrize(
    ("family", "hosts"),
    [
        ("windows", ["WIN-1", "WIN-2"]),
        ("linux", ["LNX-1"]),
        ("macos", ["MAC-1"]),
        ("unknown", ["BSD-1", "NONE-1"]),
    ],
)
@pytest.mark.asyncio
async def test_os_filter_matches_every_pc_of_that_family(fleet, family: str, hosts: list[str]) -> None:
    body = await _list_endpoints(os_family=family, limit=1)
    assert body["total"] == len(hosts)
    assert body["status_total"] == 6
    assert body["health"]["total"] == 6  # tiles stay whole-fleet while a filter is on
    assert [r["hostname"] for r in body["items"]] == hosts[:1]
    full = await _list_endpoints(os_family=family)
    assert [r["hostname"] for r in full["items"]] == hosts


@pytest.mark.asyncio
async def test_no_os_filter_lists_everything(fleet) -> None:
    body = await _list_endpoints()
    assert body["total"] == 6


@pytest.mark.asyncio
async def test_os_filter_combines_with_search(fleet) -> None:
    body = await _list_endpoints(os_family="windows", q="win-2")
    assert [r["hostname"] for r in body["items"]] == ["WIN-2"]
    assert (await _list_endpoints(os_family="linux", q="win"))["total"] == 0


@pytest.mark.parametrize("bad", ["Linux", "darwin", "other", "win"])
@pytest.mark.asyncio
async def test_os_filter_refuses_anything_but_the_four_families(fleet, bad: str) -> None:
    with pytest.raises(HTTPException) as exc:
        await _list_endpoints(os_family=bad)
    assert exc.value.status_code == 400


def test_os_query_parameter_is_named_os_on_the_wire(fleet, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import rbac
    from sidecar.app.main import app

    app.dependency_overrides[rbac.get_admin_identity] = lambda: ADMIN
    try:
        client = TestClient(app)
        r = client.get("/admin/endpoints", params={"status": "live", "os": "linux"})
        assert r.status_code == 200, r.text
        assert [row["hostname"] for row in r.json()["items"]] == ["LNX-1"]
        assert client.get("/admin/endpoints", params={"os": "bogus"}).status_code == 400
    finally:
        app.dependency_overrides.pop(rbac.get_admin_identity, None)


# ---------- Round 6 (CTO honesty fix): the console shows an OS filter only for an OS the fleet reports ----------
# os_counts: PCs per OS family over the whole view (before search, health and OS filters), like health.


@pytest.mark.asyncio
async def test_os_counts_cover_the_whole_view(fleet) -> None:
    """The console learns which OSes the fleet runs; wrong counts would offer a filter for a system no PC runs."""
    body = await _list_endpoints()
    assert body["os_counts"] == {"windows": 2, "linux": 1, "macos": 1, "unknown": 2}


@pytest.mark.asyncio
async def test_os_counts_stay_whole_view_under_filters(fleet) -> None:
    """Choosing an OS or searching must not make the other OS buttons vanish from the Computers page."""
    filters = (
        {"os_family": "linux"},
        {"os_family": "macos", "limit": 1},
        {"q": "win-2"},
        {"os_family": "linux", "q": "win"},
    )
    for kw in filters:
        body = await _list_endpoints(**kw)
        assert body["os_counts"] == {"windows": 2, "linux": 1, "macos": 1, "unknown": 2}, kw


@pytest.mark.asyncio
async def test_os_counts_of_a_windows_only_fleet(fleet) -> None:
    """A Windows-only customer is never shown Linux or macOS filters, which would suggest those agents ship."""
    fleet[:] = [d for d in fleet if d["hostname"].startswith("WIN-")]
    body = await _list_endpoints()
    assert body["os_counts"] == {"windows": 2, "linux": 0, "macos": 0, "unknown": 0}
