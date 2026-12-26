"""W7 integration: endpoint activity on W11's round-5 ``directory_sync.store.list_groups`` contract.

W11 round 5 made ``members`` a required keyword: ``members=True`` reads the member lists from Mongo only
and raises ``GroupMembersUnreadable`` when it cannot; ``members=False`` gives the rows (``cn``,
``samaccountname``, ``member_count``) without member lists. Endpoint activity (W7 AS-1) is a merge
consumer and adapts (W7 lead ruling, a consequent change; no W11 check changes):

- only ``_members`` (``enabled_people``, ``group_people``) reads members; ``directory_ready``,
  ``find_group`` and the console group list (``routes._state``) read rows only;
- members that cannot be read are off, never "on" and never "no one": the desired state reads off, and a
  group's "delete now" stays asked for (retried), never done with an empty set.
"""

from __future__ import annotations

import asyncio
import importlib
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app.auth import Identity
from sidecar.app.directory_sync import store as dstore
from sidecar.app.directory_sync.models import DirectoryGroupRecord
from sidecar.app.endpoint_activity import cache
from sidecar.app.pilot import desired_state as ds
from sidecar.tests import activity_test_fakes as F


@pytest.fixture
def env(monkeypatch, tmp_path):
    e = F.make_env(monkeypatch, tmp_path)
    e.colls["endpoint_activity"].docs = [
        F.activity_row(sid=F.SID_ONE, person="example\\user.one"),
        F.activity_row(sid=F.SID_THREE, person="example\\user.three"),
        F.activity_row(sid=F.SID_FOUR, person="example\\user.four"),  # disabled member of Finance
        F.activity_row(sid=F.SID_TWO, person="example\\user.two"),  # Sales
    ]
    yield e
    cache.clear()


def _policy():
    return importlib.import_module("sidecar.app.endpoint_activity.policy")


def _routes():
    return importlib.import_module("sidecar.app.endpoint_activity.routes")


def _principal() -> Identity:
    return Identity(tenant_id=F.TENANT, user_id="root.admin", claims={}, roles=["superadmin"])


def _admin_client() -> TestClient:
    from sidecar.app.admin_identity import get_admin_identity

    app = FastAPI()
    app.include_router(_routes().router)
    app.dependency_overrides[get_admin_identity] = _principal
    return TestClient(app)


def _block(device: str = "dev-1") -> dict[str, Any]:
    return asyncio.run(ds.build_desired_state(F.TENANT, device))["activity"]


class _RecordingListGroups:
    """``list_groups`` with the real signature (``members`` keyword-only, no default: a call without it is a
    TypeError, as with the real one). Like the real one, ``members=False`` rows carry no member lists."""

    def __init__(self) -> None:
        _snap, docs = F.directory_docs()
        self.rows = [DirectoryGroupRecord.from_dict(d) for d in docs]
        self.calls: list[bool] = []

    async def __call__(self, tenant: str, *, members: bool, include_deleted: bool = False, limit: int = 500,
                       unbounded: bool = False) -> list[DirectoryGroupRecord]:
        assert isinstance(members, bool), members
        self.calls.append(members)
        out = []
        for row in self.rows:
            copy = DirectoryGroupRecord.from_dict(row.to_dict())
            if not members:
                for name in dstore.MEMBER_FIELDS:
                    setattr(copy, name, [])
            out.append(copy)
        return out


# ---------------------------------------------------------------- (a) who reads members


def test_only_members_reads_member_lists_the_other_three_read_rows(env, monkeypatch) -> None:
    fake = _RecordingListGroups()
    monkeypatch.setattr(dstore, "list_groups", fake)
    policy = _policy()

    assert asyncio.run(policy.directory_ready(F.TENANT)) is True
    assert fake.calls == [False], "directory_ready"
    fake.calls.clear()
    assert asyncio.run(policy.find_group(F.TENANT, F.GROUP_SID)) is not None
    assert fake.calls == [False], "find_group"
    fake.calls.clear()
    asyncio.run(policy.enabled_people(F.TENANT, [F.GROUP_SID]))
    assert fake.calls == [True], "enabled_people (_members)"
    fake.calls.clear()
    asyncio.run(policy.group_people(F.TENANT, F.GROUP_SID))
    assert fake.calls == [True], "group_people (_members)"
    fake.calls.clear()
    state = asyncio.run(_routes()._state(F.TENANT))
    assert fake.calls and set(fake.calls) == {False}, "routes._state (console list and directory_ready)"
    finance = next(g for g in state["groups"] if g["key"] == F.GROUP_SID)
    assert finance["member_count"] == 3 and finance["name"] == "Finance"  # rows only still carry the count


def test_members_of_the_switched_on_group_come_from_the_member_lists(env, monkeypatch) -> None:
    monkeypatch.setattr(dstore, "list_groups", _RecordingListGroups())
    policy = _policy()
    enabled = asyncio.run(policy.enabled_people(F.TENANT, [F.GROUP_SID]))
    assert enabled.sids == {F.SID_ONE.lower(), F.SID_THREE.lower()}  # user.four is disabled
    everyone = asyncio.run(policy.group_people(F.TENANT, F.GROUP_SID))
    assert everyone.sids == {F.SID_ONE.lower(), F.SID_THREE.lower(), F.SID_FOUR.lower()}


# ---------------------------------------------------------------- (b) members unreadable reads off


def test_unreadable_members_read_the_desired_state_off(env) -> None:
    assert _block()["on"] is True
    cache.clear()
    env.colls[dstore.GROUPS_COLLECTION].fail = True
    with pytest.raises(dstore.GroupMembersUnreadable):
        asyncio.run(dstore.list_groups(F.TENANT, members=True, limit=2000))
    assert _block() == F.OFF
    assert _block("dev-2") == F.OFF


def test_unreadable_members_leave_a_group_deletion_asked_for_never_done_empty(env) -> None:
    env.colls[dstore.GROUPS_COLLECTION].fail = True
    with _admin_client() as c:
        resp = c.put(f"/admin/endpoint-activity/groups/{F.GROUP_SID}", json={"on": False, "delete_collected": True})
    assert resp.status_code == 200, resp.text
    group = env.colls["endpoint_switches"].docs[0]["activity"]["groups"][F.GROUP_SID]
    assert group.get("delete_requested_at"), "the deletion was marked done while its members could not be read"
    assert not [r for r in env.rows.rows if r["action"] == "endpoint_activity.rows_deleted"]
    assert {r["user_sid"] for r in env.colls["endpoint_activity"].docs} == {
        F.SID_ONE, F.SID_TWO, F.SID_THREE, F.SID_FOUR}
    # The members come back: the retry does it.
    env.colls[dstore.GROUPS_COLLECTION].fail = False
    off_paths = importlib.import_module("sidecar.app.endpoint_activity.off_paths")
    assert asyncio.run(off_paths.process_delete_requests(F.TENANT)) == {f"group:{F.GROUP_SID}": 3}
    assert {r["user_sid"] for r in env.colls["endpoint_activity"].docs} == {F.SID_TWO}
