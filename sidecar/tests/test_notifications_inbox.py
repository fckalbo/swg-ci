"""P6b notification inbox: life cycle, dedupe, reopen, Alertmanager sync, licence rows, guidance."""

from __future__ import annotations

import copy
from types import SimpleNamespace

import httpx
import pytest

from sidecar.app.notifications import inbox


def _match(doc: dict, flt: dict) -> bool:
    for k, v in flt.items():
        cur = doc.get(k)
        if isinstance(v, dict):
            if "$ne" in v and cur == v["$ne"]:
                return False
            if "$in" in v and cur not in v["$in"]:
                return False
        elif cur != v:
            return False
    return True


class _Cursor:
    def __init__(self, rows):
        self.rows = rows

    def sort(self, key, direction):
        self.rows.sort(key=lambda r: r.get(key), reverse=direction < 0)
        return self

    def limit(self, n):
        self.rows = self.rows[:n]
        return self

    async def to_list(self, length=None):
        return self.rows

    def __aiter__(self):
        self._it = iter(self.rows)
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration:
            raise StopAsyncIteration


class FakeColl:
    """Just enough of motor's collection for inbox.py."""

    def __init__(self):
        self.docs: dict[str, dict] = {}

    async def find_one(self, flt, projection=None):
        for d in self.docs.values():
            if _match(d, flt):
                return copy.deepcopy(d)
        return None

    async def update_one(self, flt, update, upsert=False):
        for v in update.values():
            assert isinstance(v, dict)
        fields = [f for op in update.values() for f in op]
        assert len(fields) == len(set(fields)), f"conflicting update paths: {update}"
        target = next((d for d in self.docs.values() if _match(d, flt)), None)
        inserted = False
        if target is None:
            if not upsert:
                return SimpleNamespace(modified_count=0)
            target = {"_id": flt["_id"]}
            self.docs[flt["_id"]] = target
            inserted = True
        target.update(update.get("$set", {}))
        if inserted:
            target.update(update.get("$setOnInsert", {}))
        for k, n in update.get("$inc", {}).items():
            target[k] = target.get(k, 0) + n
        for k in update.get("$unset", {}):
            target.pop(k, None)
        return SimpleNamespace(modified_count=1)

    def find(self, flt, projection=None):
        return _Cursor([copy.deepcopy(d) for d in self.docs.values() if _match(d, flt)])

    def aggregate(self, pipeline):
        flt = pipeline[0]["$match"]
        group = pipeline[1]["$group"]["_id"]  # {"state": "$state", ...}: a missing field is left out
        counts: dict[tuple, int] = {}
        for d in self.docs.values():
            if _match(d, flt):
                key = tuple((k, d[f.lstrip("$")]) for k, f in group.items() if f.lstrip("$") in d)
                counts[key] = counts.get(key, 0) + 1
        return _Cursor([{"_id": dict(k), "n": v} for k, v in counts.items()])


@pytest.fixture
def coll(monkeypatch: pytest.MonkeyPatch) -> FakeColl:
    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


@pytest.mark.asyncio
async def test_lifecycle_dedupe_ack_resolve_reopen(coll: FakeColl) -> None:
    for _ in range(5):  # repeated sync ticks of one ongoing problem
        await inbox.upsert_firing("am:x", source="alertmanager", name="HostDiskSpaceCritical", severity="critical")
    row = coll.docs["am:x"]
    assert (row["state"], row["count"]) == ("open", 1)
    assert row["title"] == "Appliance disk almost full" and row["what_to_do"]

    assert await inbox.acknowledge("am:x", user_id="ana")
    await inbox.upsert_firing("am:x", source="alertmanager", name="HostDiskSpaceCritical", severity="critical")
    assert coll.docs["am:x"]["state"] == "acknowledged"  # still firing: stays acknowledged

    await inbox.resolve("am:x")
    assert coll.docs["am:x"]["state"] == "resolved"
    await inbox.upsert_firing("am:x", source="alertmanager", name="HostDiskSpaceCritical", severity="critical")
    row = coll.docs["am:x"]
    assert (row["state"], row["count"]) == ("open", 2)  # fired again → reopened, ack cleared
    assert "acked_by" not in row


@pytest.mark.asyncio
async def test_ack_only_open_items(coll: FakeColl) -> None:
    assert not await inbox.acknowledge("missing", user_id="ana")
    await inbox.upsert_firing("evt:a", source="sidecar", name="rbi.unavailable", severity="warning")
    await inbox.resolve("evt:a")
    assert not await inbox.acknowledge("evt:a", user_id="ana")


@pytest.mark.asyncio
async def test_list_and_counts(coll: FakeColl) -> None:
    await inbox.upsert_firing("a", source="s", name="NoHealthySidecar", severity="critical")
    await inbox.upsert_firing("b", source="s", name="HostDiskSpaceLow", severity="warning")
    await inbox.upsert_firing("c", source="s", name="unknown.thing", severity="warning", summary="raw text")
    await inbox.resolve("b")
    out = await inbox.list_items(states=["open", "acknowledged"])
    assert {i["id"] for i in out["items"]} == {"a", "c"}
    assert out["counts"] == {"critical": 1, "warning": 1}
    unknown = next(i for i in out["items"] if i["id"] == "c")
    assert unknown["title"] == "raw text"  # unknown alerts still show, with their own summary


@pytest.mark.asyncio
async def test_alertmanager_sync_opens_and_resolves(coll: FakeColl) -> None:
    firing = [{"fingerprint": "f1", "labels": {"alertname": "HostDiskSpaceLow", "severity": "warning"},
               "annotations": {"summary": "disk 88%"}}]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v2/alerts"
        return httpx.Response(200, json=firing)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await inbox.sync_alertmanager(client, "http://am") == 1
        assert coll.docs["am:f1"]["state"] == "open"
        firing.clear()
        assert await inbox.sync_alertmanager(client, "http://am") == 0
    assert coll.docs["am:f1"]["state"] == "resolved"


@pytest.mark.asyncio
async def test_alertmanager_down_changes_nothing(coll: FakeColl) -> None:
    await inbox.upsert_firing("am:keep", source="alertmanager", name="X", severity="warning")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await inbox.sync_alertmanager(client, "http://am") is None
    assert coll.docs["am:keep"]["state"] == "open"  # an AM outage must not "resolve" everything


@pytest.mark.asyncio
async def test_licence_rows(coll: FakeColl, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.licensing import routes as lic_routes
    from sidecar.app.licensing import store as lic_store
    from sidecar.app.licensing.schema import LicenseContext, LicenseStatus

    state = {"status": LicenseStatus.GRACE, "used": 95, "cap": 100}

    async def _ctx(**_k):
        return LicenseContext(status=state["status"], message="License in grace period")

    async def _util(_ctx):
        return {"named_seats": {"active": state["used"], "max": state["cap"]}}

    monkeypatch.setattr(lic_store, "resolve_license_context", _ctx)
    monkeypatch.setattr(lic_routes, "_build_utilization", _util)
    await inbox.sync_licence()
    assert coll.docs["lic:licence.grace"]["state"] == "open"
    assert coll.docs["lic:licence.seats_high"]["state"] == "open"

    state.update(status=LicenseStatus.ACTIVE, used=10)
    await inbox.sync_licence()
    assert coll.docs["lic:licence.grace"]["state"] == "resolved"
    assert coll.docs["lic:licence.seats_high"]["state"] == "resolved"
