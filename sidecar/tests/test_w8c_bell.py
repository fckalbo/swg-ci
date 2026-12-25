"""W8C-1: console bell backend (spec §5.2 items 5-6, §5.3, §8 inbox; review R1-R4).

- one summary route for the badge, the panel and the dashboard "Alerts open" (R4), with no sync on GET (§8);
- the bell is scoped on the server by a Mongo filter on ``category`` (soc_analyst: security + dlp,
  helpdesk: devices, auditor and up: all);
- personal state: read (a reopen bumps the occurrence, so the row is unread again) and snooze (TTL on
  ``until``; refused for the System category and the settings source);
- acknowledge / close stay global, admin-only and audited;
- R1 producers (data leak flags, PCs not checked in, look-alike blocks), R2 (no file name, destination or
  person in the bell), R3 (events such as "link is up" or "directory sync applied" are not problems).
"""

from __future__ import annotations

import copy
import json
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import database
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity
from sidecar.app.notifications import inbox
from sidecar.tests.test_directory_reconcile import ad  # noqa: F401  (fixture)

CONSOLE_ROLES = ["superadmin", "admin", "auditor", "policy_editor", "soc_analyst", "helpdesk"]


# --------------------------------------------------------------------------- a small Mongo fake


def _get(doc: dict, path: str) -> Any:
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _match(doc: dict, flt: dict) -> bool:
    for k, v in (flt or {}).items():
        if k == "$or":
            if not any(_match(doc, sub) for sub in v):
                return False
            continue
        if k == "$and":
            if not all(_match(doc, sub) for sub in v):
                return False
            continue
        cur = _get(doc, k)
        if isinstance(v, dict) and any(str(op).startswith("$") for op in v):
            for op, arg in v.items():
                if op == "$in" and cur not in arg:
                    return False
                if op == "$nin" and cur in arg:
                    return False
                if op == "$ne" and cur == arg:
                    return False
                if op == "$exists" and (cur is not None) != bool(arg):
                    return False
                if op in ("$gt", "$gte", "$lt", "$lte"):
                    if cur is None:
                        return False
                    if op == "$gt" and not cur > arg:
                        return False
                    if op == "$gte" and not cur >= arg:
                        return False
                    if op == "$lt" and not cur < arg:
                        return False
                    if op == "$lte" and not cur <= arg:
                        return False
        elif cur != v:
            return False
    return True


class _Cursor:
    def __init__(self, rows: list[dict]):
        self.rows = rows

    def sort(self, key, direction=None):
        keys = key if isinstance(key, list) else [(key, direction if direction is not None else 1)]
        for k, d in reversed(keys):
            self.rows.sort(key=lambda r: (r.get(k) is None, r.get(k)), reverse=d < 0)
        return self

    def limit(self, n):
        self.rows = self.rows[:n] if n else self.rows
        return self

    async def to_list(self, length=None):
        return self.rows if length is None else self.rows[:length]

    def __aiter__(self):
        self._it = iter(self.rows)
        return self

    async def __anext__(self):
        try:
            return next(self._it)
        except StopIteration:
            raise StopAsyncIteration


class MiniColl:
    def __init__(self, name: str):
        self.name = name
        self.docs: list[dict] = []
        self.finds: list[dict] = []
        self.indexes: list[tuple[Any, dict]] = []
        self._n = 0

    def _new_id(self) -> str:
        self._n += 1
        return f"{self.name}-{self._n}"

    async def insert_one(self, doc):
        d = copy.deepcopy(doc)
        d.setdefault("_id", self._new_id())
        self.docs.append(d)
        return SimpleNamespace(inserted_id=d["_id"])

    async def find_one(self, flt, projection=None):
        self.finds.append(copy.deepcopy(flt))
        for d in self.docs:
            if _match(d, flt):
                return copy.deepcopy(d)
        return None

    def find(self, flt=None, projection=None):
        self.finds.append(copy.deepcopy(flt or {}))
        return _Cursor([copy.deepcopy(d) for d in self.docs if _match(d, flt or {})])

    async def count_documents(self, flt):
        self.finds.append(copy.deepcopy(flt))
        return sum(1 for d in self.docs if _match(d, flt))

    async def update_one(self, flt, update, upsert=False):
        fields = [f for op in update.values() for f in op]
        assert len(fields) == len(set(fields)), f"conflicting update paths: {update}"
        target = next((d for d in self.docs if _match(d, flt)), None)
        inserted = False
        if target is None:
            if not upsert:
                return SimpleNamespace(modified_count=0, matched_count=0, upserted_id=None)
            target = {k: v for k, v in flt.items() if not k.startswith("$") and not isinstance(v, dict)}
            target.setdefault("_id", self._new_id())
            self.docs.append(target)
            inserted = True
        target.update(copy.deepcopy(update.get("$set", {})))
        if inserted:
            target.update(copy.deepcopy(update.get("$setOnInsert", {})))
        for k, n in update.get("$inc", {}).items():
            target[k] = target.get(k, 0) + n
        for k in update.get("$unset", {}):
            target.pop(k, None)
        return SimpleNamespace(modified_count=0 if inserted else 1, matched_count=0 if inserted else 1,
                               upserted_id=target["_id"] if inserted else None)

    async def update_many(self, flt, update):
        n = 0
        for d in self.docs:
            if _match(d, flt):
                d.update(copy.deepcopy(update.get("$set", {})))
                n += 1
        return SimpleNamespace(modified_count=n)

    async def delete_one(self, flt):
        for i, d in enumerate(self.docs):
            if _match(d, flt):
                del self.docs[i]
                return SimpleNamespace(deleted_count=1)
        return SimpleNamespace(deleted_count=0)

    async def delete_many(self, flt):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not _match(d, flt)]
        return SimpleNamespace(deleted_count=before - len(self.docs))

    def aggregate(self, pipeline):
        rows = [copy.deepcopy(d) for d in self.docs]
        for stage in pipeline:
            if "$match" in stage:
                self.finds.append(copy.deepcopy(stage["$match"]))
                rows = [r for r in rows if _match(r, stage["$match"])]
            elif "$group" in stage:
                spec = stage["$group"]
                out: dict[Any, int] = {}
                if isinstance(spec["_id"], dict):  # compound key; a missing field is left out (as Mongo does)
                    for r in rows:
                        key = tuple((k, r[f.lstrip("$")]) for k, f in spec["_id"].items() if f.lstrip("$") in r)
                        out[key] = out.get(key, 0) + 1
                    rows = [{"_id": dict(k), "n": v} for k, v in out.items()]
                    continue
                field = str(spec["_id"]).lstrip("$")
                for r in rows:
                    out[r.get(field)] = out.get(r.get(field), 0) + 1
                rows = [{"_id": k, "n": v} for k, v in out.items()]
        return _Cursor(rows)

    async def create_index(self, keys, **kwargs):
        self.indexes.append((keys, kwargs))
        return kwargs.get("name") or "idx"

    def list_indexes(self):
        return _Cursor([])

    async def drop_index(self, name):
        return None

    # the inbox's own rows, by key
    def by_id(self, key: str) -> dict | None:
        return next((d for d in self.docs if d.get("_id") == key), None)


class MiniDB:
    def __init__(self):
        self.colls: dict[str, MiniColl] = {}

    def __getitem__(self, name: str) -> MiniColl:
        if name not in self.colls:
            self.colls[name] = MiniColl(name)
        return self.colls[name]


@pytest.fixture
def db(monkeypatch: pytest.MonkeyPatch) -> MiniDB:
    mdb = MiniDB()
    monkeypatch.setattr(database, "mongo_collection", SimpleNamespace(database=mdb))
    monkeypatch.setattr(database, "mongo_client", {"swg": mdb})
    monkeypatch.setattr(database, "dlp_events_collection", mdb["dlp_events"])
    from sidecar.app.notifications import bell

    bell.clear_cache()
    return mdb


@pytest.fixture
def no_sync(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every sync job raises if called: GET handlers must be read-only (spec §8)."""
    from sidecar.app.notifications import producers

    called: list[str] = []

    def _boom(name):
        async def _f(*_a, **_k):
            called.append(name)
            raise AssertionError(f"{name} ran inside a GET")

        return _f

    for name in (
        "sync_if_due", "sync_alertmanager", "sync_licence", "sync_ai_guard", "sync_audit_trail",
        "sync_envoy_certs_incomplete", "sync_intranet_not_applied", "sync_unknown_modules",
        "sync_appeal_base", "sync_password_list", "sync_producers",
    ):
        monkeypatch.setattr(inbox, name, _boom(name))
    for name in ("sync_dlp_flags", "sync_agents_not_checked_in", "sync_lookalike_blocks"):
        monkeypatch.setattr(producers, name, _boom(name))
    return called


def _client(roles: list[str], user: str = "ana") -> TestClient:
    from sidecar.app.notifications import routes

    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id=user, claims={}, roles=list(roles)
    )
    return TestClient(app)


async def _seed(db: MiniDB) -> None:
    """One open row per category, plus an acknowledged one."""
    await inbox.upsert_firing("am:disk", source="alertmanager", name="HostDiskSpaceCritical", severity="critical")
    await inbox.upsert_firing("lic:licence.seats_high", source="licence", name="licence.seats_high", severity="warning")
    await inbox.upsert_firing("evt:endpoint.unreachable", source="sidecar", name="endpoint.unreachable",
                              severity="warning")
    await inbox.upsert_firing("auth.login_spray", source="sidecar", name="auth.login_spray", severity="warning")
    await inbox.upsert_firing("dlp:files_flagged", source="dlp", name="dlp.files_flagged", severity="warning",
                              summary="2 files flagged in the last 24 hours")
    await inbox.upsert_firing("identity:x", source="sidecar", name="identity.sync_failed", severity="warning")
    await inbox.acknowledge("identity:x", user_id="sara")


ALL_IDS = {"am:disk", "lic:licence.seats_high", "evt:endpoint.unreachable", "auth.login_spray",
           "dlp:files_flagged", "identity:x"}
SCOPE = {
    "superadmin": ALL_IDS,
    "admin": ALL_IDS,
    "auditor": ALL_IDS,
    "policy_editor": ALL_IDS,
    "soc_analyst": {"auth.login_spray", "dlp:files_flagged"},
    "helpdesk": {"evt:endpoint.unreachable"},
}


# --------------------------------------------------------------------------- gates (each role)


@pytest.mark.parametrize("role", CONSOLE_ROLES)
def test_summary_and_list_open_to_every_console_role(db, no_sync, role) -> None:
    with _client([role]) as c:
        assert c.get("/admin/notifications/inbox/summary").status_code == 200
        assert c.get("/admin/notifications/inbox").status_code == 200


@pytest.mark.parametrize("roles", [[], ["viewer"], ["dlp_partner"]])
def test_summary_and_list_refuse_non_console_roles(db, no_sync, roles) -> None:
    with _client(roles) as c:
        assert c.get("/admin/notifications/inbox/summary").status_code == 403
        assert c.get("/admin/notifications/inbox").status_code == 403
        assert c.post("/admin/notifications/inbox/am:disk/read").status_code == 403
        assert c.post("/admin/notifications/inbox/am:disk/snooze", json={"for": "1h"}).status_code == 403


@pytest.mark.parametrize("role", ["auditor", "policy_editor", "soc_analyst", "helpdesk"])
@pytest.mark.asyncio
async def test_ack_and_close_stay_admin_only(db, no_sync, role) -> None:
    await _seed(db)
    with _client([role]) as c:
        assert c.post("/admin/notifications/inbox/auth.login_spray/ack").status_code == 403
        assert c.post("/admin/notifications/inbox/auth.login_spray/close", json={"reason": "x"}).status_code == 403
    assert db["notifications_inbox"].by_id("auth.login_spray")["state"] == inbox.OPEN


@pytest.mark.asyncio
async def test_ack_and_close_are_global_and_audited(db, no_sync, monkeypatch) -> None:
    from sidecar.app import admin_audit_chain

    audited: list[str] = []

    async def _append(*_a, **k):
        audited.append(k["action"])

    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", _append)
    monkeypatch.setattr(database, "admin_audit_collection", object())
    monkeypatch.setattr(database, "admin_audit_meta_collection", object())
    await _seed(db)
    with _client(["admin"], user="sam") as c:
        assert c.post("/admin/notifications/inbox/auth.login_spray/ack").status_code == 200
        assert c.post("/admin/notifications/inbox/am:disk/close", json={"reason": "disk cleaned"}).status_code == 200
    assert audited == ["notification.acknowledged", "notification.closed"]
    # Global: another person sees the same states.
    with _client(["auditor"], user="eve") as c:
        rows = {i["id"]: i for i in c.get("/admin/notifications/inbox",
                                           params={"state": "open,acknowledged,resolved"}).json()["items"]}
    assert rows["auth.login_spray"]["state"] == inbox.ACKED
    assert rows["am:disk"]["state"] == inbox.RESOLVED


@pytest.mark.parametrize("role", CONSOLE_ROLES)
@pytest.mark.asyncio
async def test_personal_routes_open_to_every_console_role(db, no_sync, role) -> None:
    await _seed(db)
    item = "evt:endpoint.unreachable" if role == "helpdesk" else "auth.login_spray"
    with _client([role]) as c:
        assert c.post(f"/admin/notifications/inbox/{item}/read").status_code == 200
        assert c.post(f"/admin/notifications/inbox/{item}/unread").status_code == 200
        assert c.post(f"/admin/notifications/inbox/{item}/snooze", json={"for": "1h"}).status_code == 200
        assert c.delete(f"/admin/notifications/inbox/{item}/snooze").status_code == 200
        assert c.post("/admin/notifications/inbox/read-all").status_code == 200


@pytest.mark.parametrize("uid", ["", "anonymous"])
@pytest.mark.asyncio
async def test_personal_routes_refuse_sessions_without_a_person(db, no_sync, uid) -> None:
    await _seed(db)
    with _client(["admin"], user=uid) as c:
        assert c.post("/admin/notifications/inbox/am:disk/read").status_code == 403
        assert c.post("/admin/notifications/inbox/auth.login_spray/snooze", json={"for": "1h"}).status_code == 403
        assert c.post("/admin/notifications/inbox/read-all").status_code == 403


# --------------------------------------------------------------------------- scope filter


@pytest.mark.parametrize("role", CONSOLE_ROLES)
@pytest.mark.asyncio
async def test_scope_by_role_in_list_and_summary(db, no_sync, role) -> None:
    await _seed(db)
    with _client([role]) as c:
        listed = c.get("/admin/notifications/inbox").json()
        summary = c.get("/admin/notifications/inbox/summary").json()
    assert {i["id"] for i in listed["items"]} == SCOPE[role]
    assert {i["id"] for i in summary["top"]} == SCOPE[role]
    expected_open = len(SCOPE[role] - {"identity:x"})
    assert sum(summary["counts"]["open"].values()) == expected_open
    assert sum(listed["counts"].values()) == expected_open


@pytest.mark.asyncio
async def test_scope_is_a_server_side_mongo_filter_on_category(db, no_sync) -> None:
    await _seed(db)
    coll = db["notifications_inbox"]
    coll.finds.clear()
    with _client(["soc_analyst"]) as c:
        c.get("/admin/notifications/inbox")
        c.get("/admin/notifications/inbox/summary")
    assert coll.finds, "no Mongo read recorded"
    for flt in coll.finds:
        assert flt.get("category") == {"$in": ["dlp", "security"]}, flt


@pytest.mark.parametrize(
    "roles,expected",
    [
        (["soc_analyst", "helpdesk"], SCOPE["soc_analyst"] | SCOPE["helpdesk"]),
        (["soc_analyst", "auditor"], ALL_IDS),
        (["helpdesk", "policy_editor"], ALL_IDS),
    ],
)
@pytest.mark.asyncio
async def test_scope_of_several_roles_is_their_union(db, no_sync, roles, expected) -> None:
    await _seed(db)
    with _client(roles) as c:
        assert {i["id"] for i in c.get("/admin/notifications/inbox").json()["items"]} == expected


@pytest.mark.asyncio
async def test_personal_actions_outside_scope_are_404(db, no_sync) -> None:
    await _seed(db)
    with _client(["helpdesk"]) as c:
        assert c.post("/admin/notifications/inbox/auth.login_spray/read").status_code == 404
        assert c.post("/admin/notifications/inbox/am:disk/snooze", json={"for": "1h"}).status_code == 404
        assert c.post("/admin/notifications/inbox/missing/read").status_code == 404


# --------------------------------------------------------------------------- read / unread


@pytest.mark.asyncio
async def test_read_row_is_unread_again_after_a_reopen(db, no_sync) -> None:
    await inbox.upsert_firing("am:disk", source="alertmanager", name="HostDiskSpaceLow", severity="warning")
    with _client(["admin"], user="ana") as c:
        assert c.get("/admin/notifications/inbox/summary").json()["mine"]["unread"] == 1
        assert c.post("/admin/notifications/inbox/am:disk/read").status_code == 200
        row = c.get("/admin/notifications/inbox").json()["items"][0]
        assert row["read"] is True
        assert c.get("/admin/notifications/inbox/summary").json()["mine"]["unread"] == 0
    # Another person has not read it.
    with _client(["admin"], user="bob") as c:
        assert c.get("/admin/notifications/inbox").json()["items"][0]["read"] is False

    await inbox.resolve("am:disk")
    await inbox.upsert_firing("am:disk", source="alertmanager", name="HostDiskSpaceLow", severity="warning")
    assert db["notifications_inbox"].by_id("am:disk")["count"] == 2
    from sidecar.app.notifications import bell

    bell.clear_cache()  # the next poll, more than 10 s later
    with _client(["admin"], user="ana") as c:
        assert c.get("/admin/notifications/inbox").json()["items"][0]["read"] is False
        assert c.get("/admin/notifications/inbox/summary").json()["mine"]["unread"] == 1


@pytest.mark.asyncio
async def test_mark_unread_and_read_all(db, no_sync) -> None:
    await _seed(db)
    with _client(["soc_analyst"], user="ana") as c:
        assert c.post("/admin/notifications/inbox/read-all").status_code == 200
        assert c.get("/admin/notifications/inbox/summary").json()["mine"]["unread"] == 0
        assert c.post("/admin/notifications/inbox/dlp:files_flagged/unread").status_code == 200
        assert c.get("/admin/notifications/inbox/summary").json()["mine"]["unread"] == 1
    # read-all marked only the rows in this person's scope
    reads = db["notification_reads"].docs
    assert {r["item_id"] for r in reads} == {"auth.login_spray"}
    assert all(r["user_id"] == "ana" for r in reads)


# --------------------------------------------------------------------------- snooze


@pytest.mark.asyncio
async def test_snooze_hides_the_row_for_me_only_and_keeps_the_truth_count(db, no_sync) -> None:
    await _seed(db)
    with _client(["admin"], user="ana") as c:
        before = c.get("/admin/notifications/inbox/summary").json()
        r = c.post("/admin/notifications/inbox/auth.login_spray/snooze", json={"for": "1h"})
        assert r.status_code == 200
        until = datetime.fromisoformat(r.json()["snoozed_until"])
        assert timedelta(minutes=59) < until - datetime.now(UTC) <= timedelta(hours=1)
        mine = c.get("/admin/notifications/inbox").json()
        assert "auth.login_spray" not in {i["id"] for i in mine["items"]}
        with_snoozed = c.get("/admin/notifications/inbox", params={"include_snoozed": "true"}).json()
        row = next(i for i in with_snoozed["items"] if i["id"] == "auth.login_spray")
        assert row["snoozed_until"]
        after = c.get("/admin/notifications/inbox/summary").json()
        assert "auth.login_spray" not in {i["id"] for i in after["top"]}
        assert after["counts"]["open"] == before["counts"]["open"]  # the badge stays the box's truth
        assert after["mine"]["snoozed"] == 1
    with _client(["admin"], user="bob") as c:
        assert "auth.login_spray" in {i["id"] for i in c.get("/admin/notifications/inbox").json()["items"]}


@pytest.mark.asyncio
async def test_snooze_one_day_and_unsnooze(db, no_sync) -> None:
    await _seed(db)
    with _client(["soc_analyst"], user="ana") as c:
        r = c.post("/admin/notifications/inbox/dlp:files_flagged/snooze", json={"for": "1d"})
        until = datetime.fromisoformat(r.json()["snoozed_until"])
        assert timedelta(hours=23, minutes=59) < until - datetime.now(UTC) <= timedelta(days=1)
        assert c.delete("/admin/notifications/inbox/dlp:files_flagged/snooze").status_code == 200
        assert "dlp:files_flagged" in {i["id"] for i in c.get("/admin/notifications/inbox").json()["items"]}


@pytest.mark.parametrize("dur", ["8h", "", "forever", "3600"])
@pytest.mark.asyncio
async def test_snooze_only_one_hour_or_one_day(db, no_sync, dur) -> None:
    await _seed(db)
    with _client(["admin"]) as c:
        assert c.post("/admin/notifications/inbox/auth.login_spray/snooze", json={"for": dur}).status_code == 422


@pytest.mark.asyncio
async def test_snooze_refused_for_system_and_settings(db, no_sync) -> None:
    await _seed(db)
    await inbox.upsert_firing("settings:appeal_base", source="settings", name="settings.appeal_base_unusable",
                              severity="warning")
    assert db["notifications_inbox"].by_id("am:disk")["category"] == "system"
    with _client(["admin"]) as c:
        r1 = c.post("/admin/notifications/inbox/am:disk/snooze", json={"for": "1h"})
        r2 = c.post("/admin/notifications/inbox/settings:appeal_base/snooze", json={"for": "1h"})
    assert r1.status_code == 400 and r2.status_code == 400
    assert db["notification_snooze"].docs == []


@pytest.mark.asyncio
async def test_snooze_store_has_a_ttl_index_on_until(db) -> None:
    from sidecar.app.notifications import personal

    await personal.ensure_indexes()
    ttl = [(k, kw) for k, kw in db["notification_snooze"].indexes if "expireAfterSeconds" in kw]
    assert ttl and ttl[0][1]["expireAfterSeconds"] == 0
    assert [f for f, _d in ttl[0][0]] == ["until"]
    assert any(kw.get("unique") for _k, kw in db["notification_reads"].indexes)


@pytest.mark.asyncio
async def test_expired_snooze_is_ignored_before_the_ttl_monitor_removes_it(db, no_sync) -> None:
    await _seed(db)
    await db["notification_snooze"].insert_one(
        {"user_id": "ana", "item_id": "auth.login_spray", "until": datetime.now(UTC) - timedelta(minutes=1)}
    )
    with _client(["admin"], user="ana") as c:
        assert "auth.login_spray" in {i["id"] for i in c.get("/admin/notifications/inbox").json()["items"]}
        assert c.get("/admin/notifications/inbox/summary").json()["mine"]["snoozed"] == 0


# --------------------------------------------------------------------------- R1 producers / R2


async def _dlp_event(db: MiniDB, *, hours_ago: float, risk_action: str = "alert", verdict: str = "ALLOW") -> None:
    await db["dlp_events"].insert_one({
        "timestamp": datetime.now(UTC) - timedelta(hours=hours_ago),
        "tenant_id": "global",
        "user_id": "jdoe@corp.example",
        "device_id": "PC-FIN-014",
        "filename_meta": {"name": "payroll-oct.xlsx"},
        "dest_host": "docs.deepl.com",
        "triggered_rule": "iban",
        "risk_action": risk_action,
        "verdict": verdict,
        "masked_samples": ["FR76 **** 1234"],
    })


@pytest.mark.asyncio
async def test_dlp_flag_row_exists_and_carries_no_file_details(db, monkeypatch) -> None:
    from sidecar.app.notifications import producers

    async def _licensed():
        return True

    monkeypatch.setattr(producers, "_dlp_licensed", _licensed)
    await _dlp_event(db, hours_ago=1)
    await _dlp_event(db, hours_ago=2, risk_action="justify")
    await _dlp_event(db, hours_ago=3, risk_action="log")      # not a flag
    await _dlp_event(db, hours_ago=30)                        # outside the 24 h window
    await producers.sync_dlp_flags()
    row = db["notifications_inbox"].by_id("dlp:files_flagged")
    assert row is not None and row["state"] == inbox.OPEN
    assert row["category"] == "dlp" and row["source"] == "dlp"
    assert row["link"] == "/data-leaks"
    assert "2" in row["summary"] and "flagged" in row["summary"]
    assert "block" not in row["summary"].lower() and "prevent" not in row["summary"].lower()

    forbidden = re.compile(r"payroll|deepl|jdoe|PC-FIN|iban|FR76", re.IGNORECASE)
    for role in ("soc_analyst", "policy_editor", "admin"):
        with _client([role]) as c:
            for path in ("/admin/notifications/inbox/summary", "/admin/notifications/inbox"):
                body = json.dumps(c.get(path).json())
                assert "dlp:files_flagged" in body
                assert not forbidden.search(body), (role, path, forbidden.search(body).group(0))


@pytest.mark.asyncio
async def test_dlp_flag_row_needs_the_dlp_licence(db, monkeypatch) -> None:
    from sidecar.app.notifications import producers

    licensed = {"on": True}

    async def _licensed():
        return licensed["on"]

    monkeypatch.setattr(producers, "_dlp_licensed", _licensed)
    await _dlp_event(db, hours_ago=1)
    await producers.sync_dlp_flags()
    assert db["notifications_inbox"].by_id("dlp:files_flagged")["state"] == inbox.OPEN
    licensed["on"] = False
    await producers.sync_dlp_flags()
    assert db["notifications_inbox"].by_id("dlp:files_flagged")["state"] == inbox.RESOLVED
    db["dlp_events"].docs.clear()
    licensed["on"] = True
    await producers.sync_dlp_flags()
    assert db["notifications_inbox"].by_id("dlp:files_flagged")["state"] == inbox.RESOLVED


@pytest.mark.asyncio
async def test_agent_pcs_not_checked_in_row(db) -> None:
    from sidecar.app.notifications import producers

    now = datetime.now(UTC)
    eps = db["pilot_endpoints"]
    await eps.insert_one({"device_id": "a", "hostname": "PC-A", "tenant_id": "global", "status": "active",
                          "last_heartbeat": now - timedelta(days=4)})
    await eps.insert_one({"device_id": "b", "hostname": "PC-B", "tenant_id": "global", "status": "active",
                          "last_heartbeat": now - timedelta(days=10)})
    await eps.insert_one({"device_id": "c", "hostname": "PC-C", "tenant_id": "global", "status": "active",
                          "last_heartbeat": now - timedelta(hours=2)})
    await eps.insert_one({"device_id": "d", "hostname": "PC-D", "tenant_id": "global", "status": "replaced",
                          "last_heartbeat": now - timedelta(days=9)})
    await producers.sync_agents_not_checked_in()
    row = db["notifications_inbox"].by_id("agent:not_checked_in")
    assert row["state"] == inbox.OPEN and row["category"] == "devices" and row["link"] == "/computers"
    assert row["labels"] == {"count": "2", "days": str(producers.AGENT_NOT_CHECKED_IN_DAYS)}
    assert "2 PCs" in row["summary"] and "PC-A" not in json.dumps(row, default=str)
    for d in eps.docs:
        d["last_heartbeat"] = now
    await producers.sync_agents_not_checked_in()
    assert db["notifications_inbox"].by_id("agent:not_checked_in")["state"] == inbox.RESOLVED


class _MiniRedis:
    def __init__(self):
        self.kv: dict[str, int] = {}
        self.ttl: dict[str, int] = {}

    async def incr(self, key):
        self.kv[key] = int(self.kv.get(key, 0)) + 1
        return self.kv[key]

    async def expire(self, key, seconds):
        self.ttl[key] = int(seconds)
        return True

    async def mget(self, keys):
        return [str(self.kv[k]).encode() if k in self.kv else None for k in keys]


@pytest.mark.asyncio
async def test_lookalike_blocks_row(db, monkeypatch) -> None:
    from sidecar.app.notifications import producers

    r = _MiniRedis()
    monkeypatch.setattr(database, "redis_client", r)
    for _ in range(3):
        await producers.count_lookalike_block()
    assert all(v > 24 * 3600 for v in r.ttl.values())
    await producers.sync_lookalike_blocks()
    row = db["notifications_inbox"].by_id("security:lookalike_blocked")
    assert row["state"] == inbox.OPEN and row["category"] == "security" and row["severity"] == "info"
    assert row["labels"]["count"] == "3" and row["link"] == "/activity"
    r.kv.clear()
    await producers.sync_lookalike_blocks()
    assert db["notifications_inbox"].by_id("security:lookalike_blocked")["state"] == inbox.RESOLVED


@pytest.mark.asyncio
async def test_lookalike_row_left_as_is_when_redis_is_down(db, monkeypatch) -> None:
    from sidecar.app.notifications import producers

    await inbox.upsert_firing("security:lookalike_blocked", source="policy", name="security.lookalike_blocked",
                              severity="info", summary="x")
    monkeypatch.setattr(database, "redis_client", None)
    assert await producers.sync_lookalike_blocks() is None
    assert db["notifications_inbox"].by_id("security:lookalike_blocked")["state"] == inbox.OPEN


@pytest.mark.asyncio
async def test_policy_lookalike_block_counts_for_the_bell(monkeypatch, jwt_key_paths) -> None:
    from sidecar.app import classifier
    from sidecar.app.edge_policy import suffix_table
    from sidecar.app.policy.deps import set_classifier_facade
    from sidecar.tests.conftest import FakeRedis
    from sidecar.app.notifications import producers
    from sidecar.app.policy import brand_lookalike, repository
    from sidecar.app.policy.models import PolicyOutcome
    from sidecar.app.policy.repository import PolicyRedisBatch
    from sidecar.app.policy.service import PolicyService
    from sidecar.tests.test_policy_service import _base_kwargs
    from unittest.mock import AsyncMock

    async def _empty_batch(*_a, **_k):
        return PolicyRedisBatch()

    set_classifier_facade(classifier)
    monkeypatch.setattr(database, "redis_client", FakeRedis())
    brand_lookalike.clear_brands_cache()
    monkeypatch.setattr(PolicyRedisBatch, "load", _empty_batch)
    monkeypatch.setattr(suffix_table, "lookup_block", lambda _d: False)
    monkeypatch.setattr(repository, "is_blocklist_domain_live", AsyncMock(return_value=False))
    kwargs = _base_kwargs(url="https://g00gle.com/login")
    decision = await PolicyService.evaluate_preamble(**kwargs)
    assert decision.outcome == PolicyOutcome.BLOCK and decision.hit_type == "brand_lookalike"
    funcs = [t.func for t in kwargs["background_tasks"].tasks]
    assert producers.count_lookalike_block in funcs
    for t in kwargs["background_tasks"].tasks:
        if t.func is producers.count_lookalike_block:
            await t()
    redis = database.redis_client

    def _bucket_total() -> int:
        return sum(int(v) for k, v in redis.kv.items() if k.startswith(producers._LOOKALIKE_REDIS_PREFIX))

    assert _bucket_total() == 1

    # Dry runs (admin classify-test → PolicyService.decide): same look-alike block, never counted.
    dry = _base_kwargs(url="https://g00gle.com/login")
    dry_decision = await PolicyService.decide(**dry, dry_run=True)
    assert dry_decision.outcome == PolicyOutcome.BLOCK and dry_decision.hit_type == "brand_lookalike"
    assert producers.count_lookalike_block not in [t.func for t in dry["background_tasks"].tasks]
    await dry["background_tasks"]()
    assert _bucket_total() == 1


# --------------------------------------------------------------------------- R3 events are not problems


@pytest.mark.asyncio
async def test_link_up_is_an_event_not_an_inbox_problem(db) -> None:
    from sidecar.app.notifications.service import NotificationService

    # A row left open by an older build is cleared when the event comes again.
    await inbox.upsert_firing("evt:network.data_link_up", source="sidecar", name="network.data_link_up",
                              severity="info")
    svc = NotificationService()
    await svc.publish("network.data_link_down", active=True, interface="eth1", role="data")
    await svc.publish("network.data_link_down", active=False, interface="eth1", role="data")
    await svc.publish("network.data_link_up", active=True, interface="eth1", role="data")
    await svc.publish("network.management_link_up", active=True, interface="eth0", role="management")
    rows = {d["_id"]: d for d in db["notifications_inbox"].docs}
    assert rows["evt:network.data_link_down"]["state"] == inbox.RESOLVED
    assert rows["evt:network.data_link_up"]["state"] == inbox.RESOLVED
    assert "evt:network.management_link_up" not in rows or rows["evt:network.management_link_up"]["state"] == inbox.RESOLVED


@pytest.mark.asyncio
async def test_an_applied_directory_sync_is_not_an_open_problem(ad) -> None:
    """R3: "Directory sync finished · 3 people added" is an event. The change a sync has just applied is not
    left open as "Directory changed since last sync" (the periodic drift check still reports real drift)."""
    from sidecar.app.directory_sync import service as dsvc

    ad["live_users"] = ad["live_users"][:-3]
    result = await dsvc.reconcile_periodic()
    assert result is not None and len(ad["saved"]) == 1
    assert ("identity.directory_drift", True) not in ad["published"]
    assert ("identity.directory_drift", False) in ad["published"]


# --------------------------------------------------------------------------- R4 / §8: one cheap source


@pytest.mark.asyncio
async def test_summary_counts_are_the_list_counts_and_the_badge(db, no_sync) -> None:
    await _seed(db)
    await inbox.upsert_firing("ai:ai.keywords_ready", source="ai_guard", name="ai.keywords_ready", severity="info")
    with _client(["auditor"]) as c:
        listed = c.get("/admin/notifications/inbox").json()
        s = c.get("/admin/notifications/inbox/summary").json()
    assert s["available"] is True
    open_counts = {k: v for k, v in s["counts"]["open"].items() if v}
    assert open_counts == listed["counts"]
    assert s["counts"]["badge"] == s["counts"]["open"]["critical"] + s["counts"]["open"]["warning"]
    assert s["counts"]["acked"] == 1
    assert s["counts"]["by_category"]["system"]["critical"] == 1
    assert s["counts"]["by_category"]["identity"]["acked"] == 1
    sev = [i["severity"] for i in s["top"]]
    rank = {"critical": 0, "warning": 1, "info": 2}
    assert sev == sorted(sev, key=lambda x: rank.get(x, 3))
    assert no_sync == []


@pytest.mark.asyncio
async def test_summary_top_is_capped_at_20(db, no_sync) -> None:
    for i in range(30):
        await inbox.upsert_firing(f"am:{i}", source="alertmanager", name=f"Alert{i}", severity="warning")
    with _client(["admin"]) as c:
        s = c.get("/admin/notifications/inbox/summary").json()
    assert len(s["top"]) == 20 and s["counts"]["open"]["warning"] == 30


@pytest.mark.parametrize("role", ["admin", "soc_analyst"])
@pytest.mark.asyncio
async def test_summary_counts_match_the_list_above_the_row_scan_cap(db, no_sync, monkeypatch, role) -> None:
    """The summary's row scan is capped (top 20 comes from it); its counts must not be. Cap patched to 3."""
    from sidecar.app.notifications import bell

    monkeypatch.setattr(bell, "_SCAN_LIMIT", 3)
    await _seed(db)
    for i in range(4):
        await inbox.upsert_firing(f"am:extra{i}", source="alertmanager", name=f"Extra{i}", severity="warning")
        await inbox.upsert_firing(f"spray:{i}", source="sidecar", name="auth.login_spray", severity="critical")
    await inbox.acknowledge("spray:0", user_id="sara")
    cats = None if role == "admin" else ["dlp", "security"]
    in_scope = [d for d in db["notifications_inbox"].docs
                if d["state"] in (inbox.OPEN, inbox.ACKED) and (cats is None or d.get("category") in cats)]
    assert len(in_scope) > 3
    with _client([role]) as c:
        listed = c.get("/admin/notifications/inbox").json()
        s = c.get("/admin/notifications/inbox/summary").json()
    open_counts = {k: v for k, v in s["counts"]["open"].items() if v}
    assert open_counts == listed["counts"]
    want: dict[str, int] = {}
    for d in in_scope:
        if d["state"] == inbox.OPEN:
            want[d["severity"]] = want.get(d["severity"], 0) + 1
    assert open_counts == want
    assert s["counts"]["acked"] == sum(1 for d in in_scope if d["state"] == inbox.ACKED)
    by_cat_total = sum(n for b in s["counts"]["by_category"].values() for n in b.values())
    assert by_cat_total == len(in_scope)


def test_summary_unavailable_without_mongo(monkeypatch, no_sync) -> None:
    from sidecar.app.notifications import bell

    bell.clear_cache()
    monkeypatch.setattr(database, "mongo_collection", None)
    with _client(["admin"]) as c:
        s = c.get("/admin/notifications/inbox/summary").json()
    assert s["available"] is False
    assert s["counts"] is None and s["top"] == []   # never a fake "0 alerts"


@pytest.mark.asyncio
async def test_summary_is_cached_briefly_and_personal_writes_refresh_it(db, no_sync) -> None:
    await _seed(db)
    coll = db["notifications_inbox"]
    with _client(["admin"], user="ana") as c:
        c.get("/admin/notifications/inbox/summary")
        n = len(coll.finds)
        c.get("/admin/notifications/inbox/summary")
        assert len(coll.finds) == n            # second poll within 10 s: no Mongo read
        c.post("/admin/notifications/inbox/auth.login_spray/read")
        assert c.get("/admin/notifications/inbox/summary").json()["mine"]["unread"] == 5


async def _run_loop_once(monkeypatch, *, leader: bool, am_ok: bool) -> list[str]:
    from sidecar.app.notifications import producers

    ran: list[str] = []
    monkeypatch.setattr(database, "shutdown_event", None)
    monkeypatch.setattr(database, "background_leader", leader)
    ticks = {"n": 0}

    async def _sleep(_s):
        ticks["n"] += 1
        if ticks["n"] > 1:
            raise StopAsyncIteration

    async def _am(_client, _url):
        ran.append("alertmanager")
        return 1 if am_ok else None

    def _ok(name):
        async def _f(*_a, **_k):
            ran.append(name)
            return None

        return _f

    class _CM:
        async def __aenter__(self):
            return None

        async def __aexit__(self, *a):
            return None

    monkeypatch.setattr(inbox, "_alertmanager_sync_sleep", _sleep)
    monkeypatch.setattr(inbox, "_alertmanager_url_for_sync", lambda: "http://am")
    monkeypatch.setattr(inbox, "_alertmanager_http_client", lambda **_k: _CM())
    monkeypatch.setattr(inbox, "sync_alertmanager", _am)
    for name in ("sync_licence", "sync_ai_guard", "sync_audit_trail", "sync_intranet_not_applied",
                 "sync_unknown_modules", "sync_appeal_base", "sync_password_list"):
        monkeypatch.setattr(inbox, name, _ok(name))

    async def _envoy():
        ran.append("sync_envoy_certs_incomplete")
        return "complete"

    monkeypatch.setattr(inbox, "sync_envoy_certs_incomplete", _envoy)
    for name in ("sync_dlp_flags", "sync_agents_not_checked_in", "sync_lookalike_blocks"):
        monkeypatch.setattr(producers, name, _ok(name))

    # W9-5b part 4 round 2 (ruling R3): the alert notices path check runs on every process that sees
    # its inputs, leader or not (conftest: this process sees them).
    async def _notify_path():
        ran.append("alerts_notify_path")
        return True

    monkeypatch.setattr(inbox, "sync_alerts_notify_path", _notify_path)
    with pytest.raises(StopAsyncIteration):
        await inbox.background_alertmanager_sync_task()
    return ran


@pytest.mark.asyncio
async def test_background_loop_runs_every_check_on_the_leader_and_stamps_as_of(db, monkeypatch) -> None:
    ran = await _run_loop_once(monkeypatch, leader=True, am_ok=False)
    assert "alertmanager" in ran and "sync_licence" in ran and "sync_dlp_flags" in ran
    assert "sync_agents_not_checked_in" in ran and "sync_lookalike_blocks" in ran
    with _client(["admin"]) as c:
        s = c.get("/admin/notifications/inbox/summary").json()
    assert s["as_of"] is not None and s["stale"] is False
    assert datetime.now(UTC) - datetime.fromisoformat(s["as_of"]) < timedelta(seconds=30)
    unchecked = {u["id"] for u in s["unchecked_checks"]}
    assert "alertmanager" in unchecked              # AM did not answer: say so, never "all clear"
    assert "licence" not in unchecked


@pytest.mark.asyncio
async def test_background_loop_off_the_leader_pulls_alertmanager_and_the_notify_path_only(db, monkeypatch) -> None:
    """Off the leader: the Alertmanager pull, and (W9-5b ruling R3) the alert notices path check where
    this process sees its inputs; none of the leader's checks."""
    ran = await _run_loop_once(monkeypatch, leader=False, am_ok=True)
    assert ran == ["alertmanager", "alerts_notify_path"]
    with _client(["admin"]) as c:
        s = c.get("/admin/notifications/inbox/summary").json()
    assert s["as_of"] is None and s["stale"] is True
    assert "licence" in {u["id"] for u in s["unchecked_checks"]}
