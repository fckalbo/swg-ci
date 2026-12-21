"""Unit tests for hostname replace, Live/Archive list, and archive-only delete."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app.pilot import store
from sidecar.app.util.timezone import utc_now


class _FakeResult:
    def __init__(self, *, modified_count: int = 0, deleted_count: int = 0) -> None:
        self.modified_count = modified_count
        self.deleted_count = deleted_count


class _FakeCursor:
    def __init__(self, rows: list[dict]) -> None:
        self._rows = [dict(r) for r in rows]

    def sort(self, *_args, **_kwargs):
        return self

    def skip(self, n: int):
        self._rows = self._rows[n:]
        return self

    def limit(self, n: int):
        self._rows = self._rows[:n]
        return self

    def __aiter__(self):
        async def _gen():
            for row in self._rows:
                yield dict(row)

        return _gen()


class _FakeColl:
    def __init__(self, docs: list[dict] | None = None) -> None:
        self.docs = [dict(d) for d in (docs or [])]

    def _match(self, doc: dict, query: dict) -> bool:
        if "$or" in query:
            extras = {k: v for k, v in query.items() if k != "$or"}
            if extras and not self._match(doc, extras):
                return False
            return any(self._match(doc, branch) for branch in query["$or"])
        for key, expected in query.items():
            actual = doc.get(key)
            if isinstance(expected, dict):
                if "$in" in expected and actual not in expected["$in"]:
                    return False
                if "$gte" in expected and not (actual is not None and actual >= expected["$gte"]):
                    return False
                if "$lt" in expected and not (actual is not None and actual < expected["$lt"]):
                    return False
            elif actual != expected:
                return False
        return True

    def find(self, query: dict):
        return _FakeCursor([d for d in self.docs if self._match(d, query)])

    async def find_one(self, query: dict):
        for doc in self.docs:
            if self._match(doc, query):
                return dict(doc)
        return None

    async def update_one(self, query: dict, update: dict):
        for doc in self.docs:
            if self._match(doc, query):
                doc.update(update.get("$set") or {})
                return _FakeResult(modified_count=1)
        return _FakeResult(modified_count=0)

    async def update_many(self, query: dict, update: dict):
        n = 0
        for doc in self.docs:
            if self._match(doc, query):
                doc.update(update.get("$set") or {})
                n += 1
        return _FakeResult(modified_count=n)

    async def insert_one(self, doc: dict):
        self.docs.append(dict(doc))
        return SimpleNamespace(inserted_id=doc.get("device_id"))

    async def delete_one(self, query: dict):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not self._match(d, query)]
        return _FakeResult(deleted_count=before - len(self.docs))

    async def delete_many(self, query: dict):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not self._match(d, query)]
        return _FakeResult(deleted_count=before - len(self.docs))

    async def count_documents(self, query: dict):
        return sum(1 for d in self.docs if self._match(d, query))


def _active(*, device_id: str, hostname: str, tenant_id: str = "global", days_ago: int = 0) -> dict:
    return {
        "device_id": device_id,
        "tenant_id": tenant_id,
        "hostname": hostname,
        "status": "active",
        "last_heartbeat": utc_now() - timedelta(days=days_ago),
    }


@pytest.mark.asyncio
async def test_replace_happy_path_fqdn_and_keep_id(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _FakeColl(
        [
            _active(device_id="old", hostname="WIN11-01.corp.local"),
            _active(device_id="keep", hostname="win11-01"),
            _active(device_id="other", hostname="WIN11-02"),
            {**_active(device_id="already", hostname="WIN11-01"), "status": "revoked"},
        ]
    )
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    replaced = await store.replace_active_hostname_siblings(
        tenant_id="global",
        hostname="WIN11-01",
        keep_device_id="keep",
    )
    assert replaced == ["old"]
    by_id = {d["device_id"]: d for d in coll.docs}
    assert by_id["old"]["status"] == "replaced"
    assert by_id["old"]["replaced_by"] == "keep"
    assert by_id["old"]["replace_reason"] == "hostname_reenroll"
    assert by_id["keep"]["status"] == "active"
    assert by_id["other"]["status"] == "active"
    assert by_id["already"]["status"] == "revoked"


@pytest.mark.asyncio
async def test_replace_empty_hostname_is_noop(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _FakeColl([_active(device_id="a", hostname="WIN11-01")])
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    assert await store.replace_active_hostname_siblings(tenant_id="global", hostname="   ") == []
    assert await store.replace_active_hostname_siblings(tenant_id="global", hostname="") == []
    assert coll.docs[0]["status"] == "active"


@pytest.mark.asyncio
async def test_replace_does_not_cross_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _FakeColl(
        [
            _active(device_id="a", hostname="WIN11-01", tenant_id="tenant-a"),
            _active(device_id="b", hostname="WIN11-01", tenant_id="tenant-b"),
        ]
    )
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    replaced = await store.replace_active_hostname_siblings(
        tenant_id="tenant-a",
        hostname="WIN11-01",
        keep_device_id="new",
    )
    assert replaced == ["a"]
    by_id = {d["device_id"]: d for d in coll.docs}
    assert by_id["a"]["status"] == "replaced"
    assert by_id["b"]["status"] == "active"


@pytest.mark.asyncio
async def test_enroll_at_cap_with_sibling_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = _FakeColl()
    monkeypatch.setattr(store, "sweep_stale_endpoints", AsyncMock())
    monkeypatch.setattr(
        store,
        "_consume_enrollment_code",
        AsyncMock(return_value={"code_id": "c1", "tenant_id": "global"}),
    )
    monkeypatch.setattr(store, "replace_active_hostname_siblings", AsyncMock(return_value=["old"]))
    monkeypatch.setattr(store, "count_active_endpoints", AsyncMock(return_value=49))
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)

    class _Payload:
        max_endpoints = 50

    class _Ctx:
        payload = _Payload()

    monkeypatch.setattr("sidecar.app.licensing.store.resolve_license_context", AsyncMock(return_value=_Ctx()))
    monkeypatch.setattr("sidecar.app.licensing.seats.assert_seat_available", AsyncMock())
    doc = await store.enroll_device(raw_code="ok", hostname="WIN11-01", os_name="windows")
    assert doc["status"] == "active"
    assert doc["hostname"] == "WIN11-01"
    assert coll.docs[0]["device_id"] == doc["device_id"]


@pytest.mark.asyncio
async def test_enroll_at_cap_without_sibling_still_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store, "sweep_stale_endpoints", AsyncMock())
    monkeypatch.setattr(store, "replace_active_hostname_siblings", AsyncMock(return_value=[]))
    monkeypatch.setattr(
        store,
        "_consume_enrollment_code",
        AsyncMock(return_value={"code_id": "c1", "tenant_id": "global"}),
    )
    monkeypatch.setattr(store, "count_active_endpoints", AsyncMock(return_value=50))

    class _Payload:
        max_endpoints = 50

    class _Ctx:
        payload = _Payload()

    monkeypatch.setattr("sidecar.app.licensing.store.resolve_license_context", AsyncMock(return_value=_Ctx()))
    with pytest.raises(PermissionError, match="seat"):
        await store.enroll_device(raw_code="ok", hostname="WIN11-02", os_name="windows")


def test_list_query_live_archive_all() -> None:
    live = store.list_endpoints_query(tenant_id="global", status="live")
    assert live["status"] == "active"
    assert "$gte" in live["last_heartbeat"]
    archive = store.list_endpoints_query(tenant_id="global", status="archive")
    assert "$or" in archive
    assert store.list_endpoints_query(tenant_id="global", status="all") == {"tenant_id": "global"}
    with pytest.raises(ValueError, match="status"):
        store.list_endpoints_query(tenant_id="global", status="nope")


@pytest.mark.asyncio
async def test_list_endpoints_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    now = utc_now()
    coll = _FakeColl(
        [
            {**_active(device_id="live", hostname="WIN11-01"), "last_heartbeat": now},
            {**_active(device_id="stale", hostname="old"), "last_heartbeat": now - timedelta(days=40)},
            {**_active(device_id="rev", hostname="gone"), "status": "revoked", "last_heartbeat": now},
        ]
    )
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    live = await store.list_endpoints(tenant_id="global", status="live")
    archive = await store.list_endpoints(tenant_id="global", status="archive")
    all_rows = await store.list_endpoints(tenant_id="global", status="all")
    assert [r["device_id"] for r in live] == ["live"]
    assert {r["device_id"] for r in archive} == {"stale", "rev"}
    assert {r["device_id"] for r in all_rows} == {"live", "stale", "rev"}


@pytest.mark.asyncio
async def test_delete_archive_ok_live_409_missing_404(monkeypatch: pytest.MonkeyPatch) -> None:
    now = utc_now()
    coll = _FakeColl(
        [
            {**_active(device_id="live", hostname="WIN11-01"), "last_heartbeat": now},
            {**_active(device_id="ghost", hostname="WIN11-01"), "status": "replaced", "last_heartbeat": now},
        ]
    )
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    assert await store.delete_device(device_id="ghost", tenant_id="global") is True
    assert all(d["device_id"] != "ghost" for d in coll.docs)
    with pytest.raises(PermissionError, match="live"):
        await store.delete_device(device_id="live", tenant_id="global")
    assert any(d["device_id"] == "live" for d in coll.docs)
    with pytest.raises(LookupError):
        await store.delete_device(device_id="missing", tenant_id="global")


@pytest.mark.asyncio
async def test_bulk_delete_empty_mixed_and_success(monkeypatch: pytest.MonkeyPatch) -> None:
    now = utc_now()
    coll = _FakeColl(
        [
            {**_active(device_id="live", hostname="WIN11-01"), "last_heartbeat": now},
            {**_active(device_id="a1", hostname="old"), "status": "inactive", "last_heartbeat": now},
            {**_active(device_id="a2", hostname="old"), "status": "revoked", "last_heartbeat": now},
        ]
    )
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    with pytest.raises(ValueError, match="empty"):
        await store.delete_devices(device_ids=[], tenant_id="global")
    with pytest.raises(PermissionError, match="live"):
        await store.delete_devices(device_ids=["a1", "live"], tenant_id="global")
    assert {d["device_id"] for d in coll.docs} == {"live", "a1", "a2"}
    n = await store.delete_devices(device_ids=["a1", "a2"], tenant_id="global")
    assert n == 2
    assert [d["device_id"] for d in coll.docs] == ["live"]


@pytest.mark.asyncio
async def test_sweep_stale_31d_inactive_1d_stays(monkeypatch: pytest.MonkeyPatch) -> None:
    now = utc_now()
    coll = _FakeColl(
        [
            {**_active(device_id="fresh", hostname="a"), "last_heartbeat": now - timedelta(days=1)},
            {**_active(device_id="old", hostname="b"), "last_heartbeat": now - timedelta(days=31)},
        ]
    )
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    n = await store.sweep_stale_endpoints()
    assert n == 1
    by_id = {d["device_id"]: d for d in coll.docs}
    assert by_id["fresh"]["status"] == "active"
    assert by_id["old"]["status"] == "inactive"


def test_endpoint_is_live_ignores_replaced() -> None:
    now = utc_now()
    cutoff = now - timedelta(days=30)
    assert store.endpoint_is_live(
        {"status": "active", "last_heartbeat": now},
        stale_cutoff=cutoff,
    )
    assert not store.endpoint_is_live(
        {"status": "replaced", "last_heartbeat": now},
        stale_cutoff=cutoff,
    )
    assert not store.endpoint_is_live(
        {"status": "active", "last_heartbeat": now - timedelta(days=40)},
        stale_cutoff=cutoff,
    )


@pytest.mark.asyncio
async def test_admin_list_rejects_bad_status(monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi import HTTPException

    from sidecar.app.auth import Identity
    from sidecar.app.pilot import admin_routes

    class _Payload:
        max_endpoints = 50

    class _Ctx:
        payload = _Payload()
        status = SimpleNamespace(value="ACTIVE")
        is_valid = True
        message = ""

    monkeypatch.setattr(admin_routes, "resolve_license_context", AsyncMock(return_value=_Ctx()))
    with pytest.raises(HTTPException) as exc:
        await admin_routes.list_endpoints(
            skip=0,
            limit=10,
            status="nope",
            q="",
            health="",
            order="heartbeat",
            principal=Identity(tenant_id="global", user_id="a", claims={}, roles=["auditor"]),
        )
    assert exc.value.status_code == 400
