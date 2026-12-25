"""W8 slice 3 (plan §4.1): group pick in the sync policy, and the import preview that writes nothing.

* ``selected_group_dns`` sits beside the OU selection, is validated like it (422 in plain words) and is
  counted in the sync audit row the same way the OUs are (``selected_ou_count``).
* ``POST /admin/directory/sync?dry_run=1`` reads the directory and answers
  ``{people, groups, added, removed, truncated_groups[]}``. It writes nothing: no Mongo, no Redis, no
  notification, no audit row, no access compile, no Keycloak sync, no member-index generation.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.app.directory_sync import routes as dir_routes
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import (
    MEMBER_CAP,
    DirectoryGroupRecord,
    InventoryRecord,
    InventorySnapshot,
    PolicyValidationError,
    SyncPolicy,
    validate_selected_groups,
)
from sidecar.app.identity import member_index
from sidecar.tests.fake_directory_groups import FakeGroupsCollection
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta

DOMAIN = "DC=corp,DC=example"
STAFF = f"OU=Staff,{DOMAIN}"
BIND_DN = f"CN=svc-sync,{STAFF}"
FINANCE = f"CN=Finance,OU=Groups,{DOMAIN}"
VPN = f"CN=VPN-Users,OU=Security,{DOMAIN}"

_WRITE_METHODS = {"set", "hset", "hdel", "delete", "publish", "incr", "expire", "sadd", "srem", "lpush",
                  "xadd", "rename", "setex", "getdel", "pipeline", "zadd", "hincrby"}


class _RecordingRedis:
    """Serves reads empty and records every write (a dry run must leave this list empty)."""

    def __init__(self) -> None:
        self.writes: list[tuple[str, tuple]] = []

    def __getattr__(self, name: str):
        async def _call(*args, **kwargs):
            if name in _WRITE_METHODS:
                self.writes.append((name, args))
                return 1
            if name == "hgetall":
                return {}
            return None

        return _call


class _Cursor:
    def sort(self, *_a, **_k):
        return self

    def limit(self, *_a, **_k):
        return self

    def __aiter__(self):
        return self

    async def __anext__(self):
        raise StopAsyncIteration


class _RecordingCollection:
    def __init__(self, name: str, writes: list, docs: list | None = None) -> None:
        self.name = name
        self.writes = writes
        # Round 5: with ``docs``, directory_groups keeps its rows (Mongo is the only copy of member lists).
        self.groups = FakeGroupsCollection(docs) if docs is not None and name == dir_store.GROUPS_COLLECTION else None

    async def find_one(self, *_a, **_k):
        return None

    def find(self, *a, **k):
        return self.groups.find(*a, **k) if self.groups is not None else _Cursor()

    async def update_one(self, *args, **k):
        self.writes.append((self.name, "update_one", args))
        if self.groups is not None:
            await self.groups.update_one(*args, **k)

    async def insert_one(self, *args, **_k):
        self.writes.append((self.name, "insert_one", args))

    async def replace_one(self, *args, **_k):
        self.writes.append((self.name, "replace_one", args))


def _user(guid: str, name: str, *, disabled: bool = False) -> InventoryRecord:
    return InventoryRecord(object_guid=guid, kind="user", name=name, ou_dn=STAFF, last_seen="t",
                           samaccountname=name, disabled=disabled)


def _grp(cn: str, dn: str, *, users=(), truncated: bool = False, count: int | None = None) -> DirectoryGroupRecord:
    return DirectoryGroupRecord(
        object_guid=f"g-{cn}", sid=f"S-1-5-21-9-{cn}", dn=dn, cn=cn,
        member_dns=[f"CN=m{i},{STAFF}" for i in range(min(count or 0, MEMBER_CAP))],
        member_user_guids=list(users), member_count=count if count is not None else len(users),
        truncated=truncated,
    )


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch):
    dir_store.reset_memory_store()
    state: dict[str, Any] = {
        "live_users": [_user("u1", "alice"), _user("u2", "bob"), _user("u4", "dina")],
        "live_groups": [_grp("Finance", FINANCE, users=["u1"]),
                        _grp("Everyone-Big", f"CN=Everyone-Big,OU=Groups,{DOMAIN}", truncated=True,
                             count=MEMBER_CAP + 40)],
        "group_calls": [], "published": [], "audit": [], "compiled": 0, "keycloak": 0,
        "rebuild": [], "mongo_writes": [], "groups_docs": [],
    }
    prior_policy = SyncPolicy(selected_ou_dns=[STAFF], include_users=True, include_computers=False,
                              include_groups=True)
    dir_store._memory_policy["global"] = prior_policy.to_dict()
    dir_store._memory_snapshot["global"] = InventorySnapshot(
        users=[_user("u1", "alice"), _user("u2", "bob"), _user("u3", "carol")], synced_at="2026-12-23T00:00:00Z",
        selected_ou_dns=[STAFF],
    ).to_dict()
    state["memory_before"] = (dict(dir_store._memory_policy), dict(dir_store._memory_snapshot),
                              dict(dir_store._memory_drift), dict(dir_store._memory_groups))

    redis = _RecordingRedis()
    state["redis"] = redis
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: _RecordingCollection(name, state["mongo_writes"], state["groups_docs"]))
    # W11 round 3: a manual sync that changes the policy writes its guarded trail row here.
    monkeypatch.setattr(database_mod, "admin_audit_collection", MemColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", MemMeta())
    monkeypatch.setattr(database_mod, "background_leader", False)  # no checkpoint writer task in this test

    async def _bind():
        return {"connection_url": "ldap://dc01.corp.example", "bind_dn": BIND_DN,
                "bind_password": "fixture-not-a-secret", "users_dn": STAFF, "use_start_tls": False}

    async def _import(_bind, _policy, _last):
        return state["live_users"], []

    def _list_groups(**kw):
        state["group_calls"].append(kw)
        return list(state["live_groups"])

    async def _publish(event_id, **fields):
        state["published"].append((event_id, fields))

    async def _audit(*_a, **kw):
        state["audit"].append(kw)

    async def _compile(_t, dry_run=False):
        state["compiled"] += 1
        return {}

    async def _keycloak(**_kw):
        state["keycloak"] += 1

    async def _rebuild(tenant, *, synced_at):
        state["rebuild"].append((tenant, synced_at))
        return True

    async def _run_blocking(fn, *a, **kw):
        return fn(*a, **kw)

    from sidecar.app import admin_directory_users
    from sidecar.app.access import compile as access_compile

    monkeypatch.setattr(dsvc, "_load_federation_bind", _bind)
    monkeypatch.setattr(dsvc, "_import_live", _import)
    monkeypatch.setattr(dsvc, "list_groups_sync", _list_groups)
    monkeypatch.setattr(dsvc, "run_blocking", _run_blocking)
    monkeypatch.setattr(dsvc, "_publish", _publish)
    monkeypatch.setattr(dsvc, "append_admin_audit_entry", _audit)
    monkeypatch.setattr(access_compile, "compile_tenant", _compile)
    monkeypatch.setattr(admin_directory_users, "trigger_keycloak_ldap_full_sync", _keycloak)
    monkeypatch.setattr(member_index, "request_rebuild", _rebuild)
    yield state
    dir_store.reset_memory_store()


ADMIN = Identity(tenant_id="global", user_id="ana", claims={}, roles=["admin"])


# --- group pick: validation -----------------------------------------------------------------------


def test_group_pick_validation_cleans_and_dedupes() -> None:
    assert validate_selected_groups([f" {FINANCE} ", FINANCE.lower(), VPN], bind_dn=BIND_DN) == [FINANCE, VPN]


@pytest.mark.parametrize(
    ("dns", "words"),
    [
        (["  "], "empty group DN"),
        (["Finance"], "not a distinguished name"),
        ([STAFF], "not as a group"),
        ([DOMAIN], "not as a group"),
        ([BIND_DN], "bind DN"),
    ],
    ids=["empty", "bare-name", "ou", "domain-root", "bind-dn"],
)
def test_group_pick_validation_refuses(dns, words) -> None:
    with pytest.raises(PolicyValidationError, match=words):
        validate_selected_groups(dns, bind_dn=BIND_DN)


def test_group_pick_validation_caps_the_list() -> None:
    from sidecar.app.directory_sync.models import MAX_SELECTED_GROUPS

    many = [f"CN=G{i},OU=Groups,{DOMAIN}" for i in range(MAX_SELECTED_GROUPS + 1)]
    with pytest.raises(PolicyValidationError, match=str(MAX_SELECTED_GROUPS)):
        validate_selected_groups(many)


def test_policy_round_trips_selected_groups() -> None:
    pol = SyncPolicy(selected_ou_dns=[STAFF], selected_group_dns=[FINANCE])
    assert pol.to_dict()["selected_group_dns"] == [FINANCE]
    assert SyncPolicy.from_dict(pol.to_dict()).selected_group_dns == [FINANCE]
    assert SyncPolicy.from_dict({"selected_ou_dns": [STAFF]}).selected_group_dns == []  # old rows


@pytest.mark.asyncio
async def test_save_policy_refuses_a_bad_group_with_422(box) -> None:
    with pytest.raises(HTTPException) as err:
        await dsvc.save_policy("global", SyncPolicy(selected_ou_dns=[STAFF], selected_group_dns=[STAFF]),
                               bind_dn=BIND_DN)
    assert err.value.status_code == 422


@pytest.mark.asyncio
async def test_save_policy_keeps_the_group_pick(box) -> None:
    saved = await dsvc.save_policy("global", SyncPolicy(selected_ou_dns=[STAFF], selected_group_dns=[VPN]),
                                   bind_dn=BIND_DN)
    assert saved.selected_group_dns == [VPN]
    assert (await dir_store.load_policy("global")).selected_group_dns == [VPN]


# --- real sync: picked groups imported, counted in the audit row, index rebuild asked ----------


@pytest.mark.asyncio
async def test_sync_imports_picked_groups_and_audits_the_count(box) -> None:
    result = await dsvc.sync_now(ADMIN, selected_ou_dns=[STAFF], selected_group_dns=[VPN],
                                 include_computers=False, include_groups=False)
    assert result.groups_imported == 2
    (call,) = box["group_calls"]
    assert call["selected_group_dns"] == [VPN]
    assert call["include_ou_groups"] is False
    (row,) = box["audit"]
    assert row["action"] == "directory_ou_sync"
    assert row["details"]["selected_ou_count"] == 1
    assert row["details"]["selected_group_count"] == 1
    assert box["rebuild"] == [("global", result.last_sync)]


@pytest.mark.asyncio
async def test_sync_without_ou_groups_or_picks_pulls_no_groups(box) -> None:
    await dsvc.sync_now(ADMIN, selected_ou_dns=[STAFF], selected_group_dns=[], include_computers=False,
                        include_groups=False)
    assert box["group_calls"] == []


# --- dry run ----------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dry_run_returns_the_preview_shape(box) -> None:
    preview = await dsvc.sync_now(ADMIN, selected_ou_dns=[STAFF], include_computers=False, include_groups=True,
                                  dry_run=True)
    out = preview.to_dict()
    assert out["dry_run"] is True
    assert out["people"] == 3
    assert out["groups"] == 2
    assert out["added"] == 1      # dina
    assert out["removed"] == 1    # carol
    (big,) = out["truncated_groups"]
    assert big["name"] == "Everyone-Big"
    assert big["members_known"] == MEMBER_CAP
    assert big["member_count"] == MEMBER_CAP + 40
    assert big["id"] == "S-1-5-21-9-Everyone-Big"


@pytest.mark.asyncio
async def test_dry_run_writes_nothing(box) -> None:
    await dsvc.sync_now(ADMIN, selected_ou_dns=[STAFF], selected_group_dns=[VPN], include_computers=False,
                        include_groups=True, dry_run=True)
    assert box["redis"].writes == []
    assert box["mongo_writes"] == []
    assert box["published"] == []
    assert box["audit"] == []
    assert box["compiled"] == 0
    assert box["keycloak"] == 0
    assert box["rebuild"] == []
    after = (dict(dir_store._memory_policy), dict(dir_store._memory_snapshot),
             dict(dir_store._memory_drift), dict(dir_store._memory_groups))
    assert after == box["memory_before"]


@pytest.mark.asyncio
async def test_dry_run_still_validates_the_policy(box) -> None:
    with pytest.raises(HTTPException) as err:
        await dsvc.sync_now(ADMIN, selected_ou_dns=[STAFF], selected_group_dns=["nope"], dry_run=True)
    assert err.value.status_code == 422
    assert box["redis"].writes == [] and box["mongo_writes"] == []


@pytest.mark.asyncio
async def test_dry_run_directory_failure_is_502_and_publishes_nothing(box, monkeypatch) -> None:
    async def _down(*_a, **_k):
        raise RuntimeError("dc01 not answering")

    monkeypatch.setattr(dsvc, "_import_live", _down)
    with pytest.raises(HTTPException) as err:
        await dsvc.sync_now(ADMIN, selected_ou_dns=[STAFF], dry_run=True)
    assert err.value.status_code == 502
    assert box["published"] == [] and box["redis"].writes == []


# --- route: same auth as the real sync, dry_run=1 reaches the service ------------------------------


def _client(monkeypatch, roles: list[str], seen: list) -> TestClient:
    from sidecar.app.admin_identity import get_admin_identity

    async def _sync_now(principal, **kw):
        seen.append(kw)
        from sidecar.app.directory_sync.models import DriftReport, SyncPreview

        return SyncPreview(people=0, computers=0, groups=0, drift=DriftReport(), truncated_groups=[])

    monkeypatch.setattr(dir_routes.service, "sync_now", _sync_now)
    app = FastAPI()
    app.include_router(dir_routes.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="ana", claims={"roles": roles}, roles=roles)
    return TestClient(app)


def test_route_passes_dry_run_and_group_pick(monkeypatch) -> None:
    seen: list = []
    client = _client(monkeypatch, ["admin"], seen)
    r = client.post("/admin/directory/sync?dry_run=1", json={"selected_ou_dns": [STAFF], "selected_group_dns": [VPN]})
    assert r.status_code == 200, r.text
    assert r.json()["dry_run"] is True
    assert seen[0]["dry_run"] is True and seen[0]["selected_group_dns"] == [VPN]


def test_route_real_sync_is_not_a_dry_run(monkeypatch) -> None:
    seen: list = []
    client = _client(monkeypatch, ["admin"], seen)
    client.post("/admin/directory/sync", json={"selected_ou_dns": [STAFF]})
    assert seen[0]["dry_run"] is False


@pytest.mark.parametrize("roles", [["auditor"], ["helpdesk"], ["policy_editor"]])
def test_route_dry_run_needs_the_same_role_as_the_real_sync(monkeypatch, roles) -> None:
    seen: list = []
    client = _client(monkeypatch, roles, seen)
    for path in ("/admin/directory/sync?dry_run=1", "/admin/directory/sync"):
        r = client.post(path, json={"selected_ou_dns": [STAFF]})
        assert r.status_code == 403, (path, r.status_code)
    assert seen == []


def test_api_tokens_are_treated_the_same_for_preview_and_sync() -> None:
    """The real sync takes console-scope API tokens (it is not an interactive-only prefix); so does the preview."""
    from sidecar.app.api_tokens import path_requires_interactive_session

    assert path_requires_interactive_session("/admin/directory/sync") is False
    assert path_requires_interactive_session("/admin/directory/sync?dry_run=1") is False
