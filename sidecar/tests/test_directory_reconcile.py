"""P5 directory reconciler: group resolution rules + periodic apply with a mass-removal guard."""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from sidecar.app import config as config_mod
from sidecar.app.access import resolve as access_resolve
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync.models import (
    DirectoryGroupRecord,
    InventoryRecord,
    InventorySnapshot,
    SyncPolicy,
)


def _user(guid: str, name: str, *, disabled: bool = False) -> InventoryRecord:
    return InventoryRecord(object_guid=guid, kind="user", name=name, ou_dn="OU=Staff,DC=corp",
                           last_seen="t", disabled=disabled)


def _group(cn: str, *, users=(), groups=(), truncated=False) -> DirectoryGroupRecord:
    return DirectoryGroupRecord(
        object_guid=f"g-{cn}", sid=f"S-{cn}", dn=f"CN={cn},OU=Groups,DC=corp", cn=cn,
        member_dns=[f"CN={g},OU=Groups,DC=corp" for g in groups],
        member_user_guids=list(users), truncated=truncated,
    )


SNAP = InventorySnapshot(users=[_user("u1", "alice"), _user("u2", "bob", disabled=True), _user("u3", "carol")])


def _resolve(group_id: str, groups):
    return access_resolve._resolve_ad_group(group_id, groups, SNAP, stack=set())


def test_disabled_account_gets_nothing() -> None:
    subjects, preds = _resolve("S-Finance", [_group("Finance", users=["u1", "u2"])])
    assert "alice" in subjects and "bob" not in subjects
    assert any("disabled" in p for p in preds)


def test_disabled_only_group_does_not_fall_back_to_dn_names() -> None:
    g = _group("Ops", users=["u2"])
    g.member_dns = ["CN=bob,OU=Staff,DC=corp"]
    subjects, _ = _resolve("S-Ops", [g])
    assert subjects == []


def test_truncated_group_fails_closed() -> None:
    subjects, preds = _resolve("S-Big", [_group("Big", users=["u1", "u3"], truncated=True)])
    assert subjects == []
    assert any("fail-closed" in p for p in preds)


def test_nested_group_expanded_and_cycle_safe() -> None:
    groups = [
        _group("Finance", users=["u1"], groups=["Finance-Paris"]),
        _group("Finance-Paris", users=["u3"], groups=["Finance"]),  # cycle back to the parent
    ]
    subjects, preds = _resolve("S-Finance", groups)
    assert {"alice", "carol"} <= set(subjects)
    assert any("cycle skipped" in p for p in preds)


def test_nested_truncated_child_grants_nothing_from_child() -> None:
    groups = [_group("All", users=["u1"], groups=["Huge"]), _group("Huge", users=["u3"], truncated=True)]
    subjects, preds = _resolve("S-All", groups)
    assert "alice" in subjects and "carol" not in subjects
    assert any("fail-closed" in p for p in preds)


# --- reconciler -----------------------------------------------------------------------------


@pytest.fixture
def ad(monkeypatch: pytest.MonkeyPatch):
    state = {
        "previous": InventorySnapshot(users=[_user(f"u{i}", f"user{i}") for i in range(40)]),
        "live_users": [_user(f"u{i}", f"user{i}") for i in range(40)],
        "saved": [], "published": [], "compiled": 0,
    }

    async def _bind():
        return {"connection_url": "ldap://x", "bind_dn": "b", "bind_password": "p", "use_start_tls": False}

    async def _policy(_t):
        return SyncPolicy(selected_ou_dns=["OU=Staff,DC=corp"], include_users=True,
                          include_computers=False, include_groups=False)

    async def _snapshot(_t):
        return state["previous"]

    async def _import(_bind, _policy, _last):
        return state["live_users"], []

    async def _save_snapshot(_t, snap):
        state["saved"].append(snap)

    async def _noop(*_a, **_k):
        return None

    async def _publish(event_id, **fields):
        state["published"].append((event_id, fields.get("active", True)))

    async def _compile(_t, dry_run=False):
        state["compiled"] += 1
        return {}

    from sidecar.app.access import compile as access_compile

    monkeypatch.setattr(dsvc, "_load_federation_bind", _bind)
    monkeypatch.setattr(dsvc.store, "load_policy", _policy)
    monkeypatch.setattr(dsvc.store, "load_snapshot", _snapshot)
    monkeypatch.setattr(dsvc.store, "save_snapshot", _save_snapshot)
    monkeypatch.setattr(dsvc.store, "save_last_drift", _noop)
    monkeypatch.setattr(dsvc, "_import_live", _import)
    monkeypatch.setattr(dsvc, "_publish", _publish)
    monkeypatch.setattr(access_compile, "compile_tenant", _compile)
    monkeypatch.setattr(dsvc.database, "admin_audit_collection", None)
    monkeypatch.setattr(config_mod, "DIRECTORY_AUTO_SYNC", True)
    monkeypatch.setattr(config_mod, "DIRECTORY_MASS_REMOVAL_PCT", 20)
    return state


@pytest.mark.asyncio
async def test_reconcile_applies_normal_change_and_recompiles(ad) -> None:
    ad["live_users"] = ad["live_users"][:-3]  # 3 leavers: normal
    result = await dsvc.reconcile_periodic()
    assert result is not None and result.users_imported == 37
    assert len(ad["saved"]) == 1 and ad["compiled"] == 1
    assert ("identity.sync_held", True) not in ad["published"]


@pytest.mark.asyncio
async def test_reconcile_holds_mass_removal(ad) -> None:
    ad["live_users"] = ad["live_users"][:10]  # 30 of 40 gone at once: wrong OU / bind account?
    assert await dsvc.reconcile_periodic() is None
    assert ad["saved"] == [] and ad["compiled"] == 0  # last good state kept, access unchanged
    assert ("identity.sync_held", True) in ad["published"]


@pytest.mark.asyncio
async def test_manual_sync_applies_held_change(ad) -> None:
    from sidecar.app.auth import Identity

    ad["live_users"] = ad["live_users"][:10]
    admin = Identity(tenant_id="global", user_id="ana", claims={})
    result = await dsvc.sync_now(admin, selected_ou_dns=["OU=Staff,DC=corp"], include_computers=False)
    assert result.users_imported == 10 and ad["compiled"] == 1  # admin pressed Sync now = approval
    assert ("identity.sync_held", False) in ad["published"]


@pytest.mark.asyncio
async def test_first_import_is_never_automatic(ad) -> None:
    ad["previous"] = None
    assert await dsvc.reconcile_periodic() is None
    assert ad["saved"] == []


@pytest.mark.asyncio
async def test_auto_sync_off_only_reports_drift(ad, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "DIRECTORY_AUTO_SYNC", False)
    called = {}

    async def _drift(*, tenant="global"):
        called["drift"] = tenant

    monkeypatch.setattr(dsvc, "check_drift_periodic", _drift)
    await dsvc.reconcile_periodic()
    assert called == {"drift": "global"} and ad["saved"] == []


def test_ldap_disabled_bit() -> None:
    from sidecar.app.directory_sync.ldap_browse import _account_disabled

    assert _account_disabled({"userAccountControl": "514"}) is True   # NORMAL_ACCOUNT | ACCOUNTDISABLE
    assert _account_disabled({"userAccountControl": "512"}) is False
    assert _account_disabled({}) is False                              # non-AD LDAP
