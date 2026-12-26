"""W11 slice 3, round 2 (review F1-F5 and Q3; CTO RULING W11 S3): directory reads that cannot be verified.

* F1: a refused first page (or a page that stops part way) fails the sync: 409 ``selected_ou_missing``
  for a selected OU that is gone, else 502 ``directory_read_incomplete``. Nothing is saved: no policy,
  snapshot, drift or groups (Mongo, Redis, memory), no index rebuild request, no new generation.
* Q3: members of a picked group outside the selected OUs are read with the AD in-chain match (paged,
  users only) and kept in the snapshot for rule matching only (``source="picked_group"``).
* F4: the sync reads the forest's crossRef objects for the NetBIOS → DNS domain map.
* F5: ``PUT /admin/directory/sync-policy`` is a guarded admin change (``directory_sync_policy.updated``).

The directory below is an ldap3 2.9 stand-in. Like ldap3 (``core/connection.py:861``), ``search()``
returns True when a refused answer still carried entries (timeLimitExceeded does), so only the result
code tells a partial page from a complete one.
"""

from __future__ import annotations

import sys
import types
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.auth import Identity
from sidecar.app.directory_sync import ldap_browse
from sidecar.app.directory_sync import routes as dir_routes
from sidecar.app.directory_sync import service as dsvc
from sidecar.app.directory_sync import store as dir_store
from sidecar.app.directory_sync.models import InventoryRecord, InventorySnapshot, SyncPolicy
from sidecar.app.identity import member_index as mi
from sidecar.tests.fake_directory_policy import FakePolicyCollection
from sidecar.tests.test_audit_chain_verify_w2 import MemColl, MemMeta
from sidecar.tests.test_w8_s3_sync_dry_run import _RecordingCollection, _RecordingRedis

PAGED_OID = "1.2.840.113556.1.4.319"
IN_CHAIN_OID = "1.2.840.113556.1.4.1941"
DOMAIN = "DC=corp,DC=example"
STAFF = f"OU=Staff,{DOMAIN}"
EXTERNAL = f"OU=External,{DOMAIN}"
SECURITY = f"OU=Security,{DOMAIN}"
SALES = f"OU=Sales,{DOMAIN}"
FINANCE = f"CN=Finance,OU=Groups,{DOMAIN}"
VPN = f"CN=VPN-Users,{SECURITY}"
VPN2 = f"CN=VPN-Backup,{SECURITY}"
CONTRACTORS = f"CN=VPN-Contractors,{EXTERNAL}"
CONFIG_NC = f"CN=Configuration,{DOMAIN}"
PARTITIONS = f"CN=Partitions,{CONFIG_NC}"
BIND_DN = f"CN=svc-sync,{STAFF}"
USERS_FILTER = "(&(objectClass=user)(!(objectClass=computer)))"
RESULT_CODES = {"timeLimitExceeded": 3, "insufficientAccessRights": 50, "busy": 51, "noSuchObject": 32,
                "strongerAuthRequired": 8}
F1_CODES = ["timeLimitExceeded", "insufficientAccessRights", "busy", "noSuchObject"]
READ_MESSAGE = "Could not import directory objects from the selected OUs."
ADMIN = Identity(tenant_id="global", user_id="ana", claims={}, roles=["admin"])


def _unescape(value: str) -> str:
    """RFC 4515 ``\\xx`` escapes back to characters."""
    out, i = [], 0
    while i < len(value):
        if value[i] == "\\":
            out.append(chr(int(value[i + 1:i + 3], 16)))
            i += 3
        else:
            out.append(value[i])
            i += 1
    return "".join(out)


def _user(guid: str, cn: str, ou: str, *, disabled: bool = False) -> dict[str, Any]:
    dn = f"CN={cn},{ou}"
    return {"kind": "user", "dn": dn, "attrs": {
        "objectGUID": guid, "cn": cn, "displayName": cn.title(), "sAMAccountName": cn, "distinguishedName": dn,
        "userAccountControl": "514" if disabled else "512", "mail": f"{cn}@corp.example",
        "telephoneNumber": "+1 555 0100"}}


def _computer(guid: str, cn: str, ou: str) -> dict[str, Any]:
    dn = f"CN={cn},{ou}"
    return {"kind": "computer", "dn": dn, "attrs": {"objectGUID": guid, "cn": cn, "distinguishedName": dn,
                                                     "dNSHostName": f"{cn.lower()}.corp.example"}}


def _group(dn: str, members: list[str], *, n: int) -> dict[str, Any]:
    cn = dn.split(",", 1)[0].split("=", 1)[1]
    return {"kind": "group", "dn": dn, "attrs": {
        "objectGUID": f"guid-{cn}", "objectSid": f"S-1-5-21-1-2-3-{1000 + n}", "cn": cn, "sAMAccountName": cn,
        "distinguishedName": dn, "member": list(members), "groupType": "-2147483646"}}


def _cross_ref(netbios: str, dns_root: str) -> dict[str, Any]:
    dn = f"CN={netbios},{PARTITIONS}"
    return {"kind": "crossref", "dn": dn, "attrs": {"nETBIOSName": netbios, "dnsRoot": dns_root,
                                                     "distinguishedName": dn}}


class _Directory:
    """ldap3 Connection stand-in for a small AD (users, computers, groups with ``member``, rootDSE, crossRefs).

    ``refuse[kind] = (result name, page)`` answers that search kind with the LDAP result on that page
    (1 = first). Kinds: users, computers, group_members (the user pass of the group read), ou_groups,
    picked_group (base read), picked_group_members (in-chain), root_dse, cross_ref, all_groups (the
    round-3b DN-only read of every group: entries carry ``entry_dn`` only, as with attributes ``1.1``).
    """

    def __init__(self, entries: list[dict[str, Any]], *, root_dse: dict[str, Any] | None = None) -> None:
        self.entries_db = list(entries)
        self.root_dse = {"configurationNamingContext": CONFIG_NC} if root_dse is None else root_dse
        self.refuse: dict[str, tuple[str, int]] = {}
        self.raise_on: dict[str, tuple[Exception, int]] = {}  # kind → (exception, page): no LDAP result at all
        self.calls: list[dict[str, Any]] = []
        self.entries: list[Any] = []
        self.result: dict[str, Any] = {}
        self.last_error: str | None = None

    def open(self) -> None:
        return None

    def bind(self) -> bool:
        return True

    def unbind(self) -> None:
        return None

    def _by_dn(self) -> dict[str, dict[str, Any]]:
        return {e["dn"].casefold(): e for e in self.entries_db}

    def _chain(self, group_dn: str) -> set[str]:
        by_dn, seen, found, stack = self._by_dn(), set(), set(), [group_dn.casefold()]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            g = by_dn.get(cur)
            if g is None or g["kind"] != "group":
                continue
            for m in g["attrs"]["member"]:
                e = by_dn.get(m.casefold())
                if e is not None and e["kind"] == "user":
                    found.add(m.casefold())
                elif e is not None and e["kind"] == "group":
                    stack.append(m.casefold())
        return found

    @staticmethod
    def _kind(base: str, filt: str, scope: Any, attributes: list[str] | None) -> str:
        if base == "" and scope == "BASE":
            return "root_dse"
        if filt.startswith("(&(objectClass=crossRef)"):
            return "cross_ref"
        if f"memberOf:{IN_CHAIN_OID}:=" in filt:
            return "picked_group_members"
        if filt == USERS_FILTER:
            return "users" if "userAccountControl" in (attributes or []) else "group_members"
        if filt == "(objectClass=computer)":
            return "computers"
        if filt == "(objectClass=group)":
            return "picked_group" if scope == "BASE" else "ou_groups"
        if filt == "(objectCategory=group)":
            return "all_groups"
        return "unknown"

    def _rows(self, kind: str, base: str, filt: str, scope: Any) -> list[dict[str, Any]]:
        if kind == "root_dse":
            return [{"attrs": dict(self.root_dse)}] if self.root_dse else []
        b = base.casefold()

        def under(e: dict[str, Any]) -> bool:
            dn = e["dn"].casefold()
            if scope == "BASE":
                return dn == b
            if scope == "LEVEL":
                return dn.endswith("," + b) and dn.count(",") == b.count(",") + 1
            return dn == b or dn.endswith("," + b)

        if kind == "cross_ref":
            return [e for e in self.entries_db if e["kind"] == "crossref" and under(e)]
        if kind == "picked_group_members":
            group_dn = _unescape(filt.split(f"memberOf:{IN_CHAIN_OID}:=", 1)[1][:-2])
            chain = self._chain(group_dn)
            return [e for e in self.entries_db if e["kind"] == "user" and under(e) and e["dn"].casefold() in chain]
        want = {"users": "user", "group_members": "user", "computers": "computer", "ou_groups": "group",
                "picked_group": "group", "all_groups": "group"}.get(kind)
        return [e for e in self.entries_db if e["kind"] == want and under(e)]

    @staticmethod
    def _entry(kind: str, e: dict[str, Any]) -> SimpleNamespace:
        return SimpleNamespace(entry_dn=e["dn"]) if kind == "all_groups" else SimpleNamespace(**e["attrs"])

    def search(self, *, search_base: str, search_filter: str, search_scope: Any = None, attributes=None,
               size_limit: int = 0, time_limit: int = 0, paged_size: int | None = None, paged_cookie: Any = None,
               **_kw) -> bool:
        kind = self._kind(search_base, search_filter, search_scope, attributes)
        self.calls.append({"kind": kind, "base": search_base, "filter": search_filter, "scope": search_scope,
                           "attributes": list(attributes or []), "paged_size": paged_size, "cookie": paged_cookie,
                           "time_limit": time_limit})
        rows = self._rows(kind, search_base, search_filter, search_scope)
        start = int(paged_cookie.decode()) if paged_cookie else 0
        page_no = 1 if not paged_cookie else 2
        boom = self.raise_on.get(kind)
        if boom and boom[1] == page_no:
            self.result = {}
            raise boom[0]
        refused = self.refuse.get(kind)
        if refused and refused[1] == page_no:
            name = refused[0]
            partial = rows[start:start + 2] if name == "timeLimitExceeded" else []
            self.entries = [self._entry(kind, e) for e in partial]
            self.result = {"result": RESULT_CODES[name], "description": name, "controls": {}}
            self.last_error = name
            return bool(partial)
        size = paged_size or len(rows) or 1
        page = rows[start:start + size] if paged_size else rows
        nxt = start + size
        cookie = str(nxt).encode() if paged_size and nxt < len(rows) else b""
        self.entries = [self._entry(kind, e) for e in page]
        self.result = {"result": 0, "description": "success"}
        if paged_size:
            self.result["controls"] = {PAGED_OID: {"value": {"size": 0, "cookie": cookie}}}
        self.last_error = None
        return True


def _patch_ldap(monkeypatch: pytest.MonkeyPatch, conn: _Directory) -> None:
    mod = types.ModuleType("ldap3")
    mod.SUBTREE, mod.BASE, mod.LEVEL, mod.NONE, mod.SIMPLE = "SUBTREE", "BASE", "LEVEL", "NONE", "SIMPLE"
    mod.Tls = lambda **kwargs: SimpleNamespace(**kwargs)
    mod.Server = lambda *args, **kwargs: object()
    mod.Connection = lambda *args, **kwargs: conn
    monkeypatch.setitem(sys.modules, "ldap3", mod)


def _corp(*, extra: list[dict[str, Any]] = ()) -> list[dict[str, Any]]:
    """alice and bob in Staff; dave, erin (disabled) and frank outside the OUs. VPN-Users is picked and holds
    alice, dave, erin and the VPN-Contractors group (not imported), which holds frank."""
    return [
        _user("u-alice", "alice", STAFF), _user("u-bob", "bob", STAFF),
        _user("u-dave", "dave", EXTERNAL), _user("u-erin", "erin", EXTERNAL, disabled=True),
        _user("u-frank", "frank", EXTERNAL), _user("u-gina", "gina", EXTERNAL),
        _computer("c-1", "PC1", STAFF),
        _group(FINANCE, [f"CN=alice,{STAFF}"], n=1),
        _group(VPN, [f"CN=alice,{STAFF}", f"CN=dave,{EXTERNAL}", f"CN=erin,{EXTERNAL}", CONTRACTORS], n=2),
        _group(CONTRACTORS, [f"CN=frank,{EXTERNAL}"], n=3),
        _cross_ref("CORP", "corp.example"),
        *extra,
    ]


_BIND = {"connection_url": "ldap://dc01.corp.example:389", "bind_dn": BIND_DN, "bind_password": "fixture-not-a-secret",
         "users_dn": STAFF, "use_start_tls": False}


@pytest.fixture
def ad(monkeypatch: pytest.MonkeyPatch):
    """A real sync (ldap_browse included) against ``_Directory``, with every store recording its writes."""
    dir_store.reset_memory_store()
    mi.reset_for_tests()
    conn = _Directory(_corp())
    _patch_ldap(monkeypatch, conn)
    state: dict[str, Any] = {"dir": conn, "published": [], "audit": [], "compiled": 0, "keycloak": 0,
                             "mongo_writes": [], "admin_user_writes": [], "groups_docs": []}
    dir_store._memory_policy["global"] = SyncPolicy(selected_ou_dns=[STAFF], include_users=True,
                                                    include_computers=True, include_groups=True).to_dict()
    dir_store._memory_snapshot["global"] = InventorySnapshot(
        users=[InventoryRecord(object_guid="u-alice", kind="user", name="alice", ou_dn=STAFF, last_seen="t",
                               samaccountname="alice")],
        synced_at="2026-12-23T00:00:00Z", selected_ou_dns=[STAFF]).to_dict()
    dir_store._memory_groups["global"] = [{"object_guid": "guid-Finance", "sid": "S-1-5-21-1-2-3-1001",
                                           "dn": FINANCE, "cn": "Finance", "member_user_guids": ["u-alice"]}]
    redis = _RecordingRedis()
    state["redis"] = redis
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: _RecordingCollection(name, state["mongo_writes"], state["groups_docs"]))
    monkeypatch.setattr(database_mod, "admin_users_collection",
                        _RecordingCollection("admin_users", state["admin_user_writes"]))
    # The admin trail: a manual sync that changes the policy writes directory_sync_policy.updated here
    # (round 3). The sync's own rows (directory_ou_sync, ...) go through ``_audit`` below.
    state["trail"] = MemColl()
    monkeypatch.setattr(database_mod, "admin_audit_collection", state["trail"])
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", MemMeta())
    monkeypatch.setattr(database_mod, "background_leader", False)  # no checkpoint writer task in this test
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    monkeypatch.setattr(config_mod, "DIRECTORY_MASS_REMOVAL_PCT", 20)
    # A published generation this sync must leave in place when it fails.
    mi._cache["global"] = mi.MemberIndex.from_doc(  # noqa: SLF001
        {"version": mi.INDEX_VERSION, "tenant": "global", "generation": 7, "built_at": "t",
         "directory_synced_at": "2026-12-23T00:00:00Z"})

    async def _bind():
        return dict(_BIND)

    async def _publish(event_id, **fields):
        state["published"].append((event_id, fields))

    async def _audit(*_a, **kw):
        state["audit"].append(kw)

    async def _compile(_t, dry_run=False):
        state["compiled"] += 1
        return {}

    async def _keycloak(**_kw):
        state["keycloak"] += 1

    async def _run_blocking(fn, *a, **kw):
        return fn(*a, **kw)

    from sidecar.app import admin_directory_users
    from sidecar.app.access import compile as access_compile

    monkeypatch.setattr(dsvc, "_load_federation_bind", _bind)
    monkeypatch.setattr(dsvc, "run_blocking", _run_blocking)
    monkeypatch.setattr(dsvc, "_publish", _publish)
    monkeypatch.setattr(dsvc, "append_admin_audit_entry", _audit)
    monkeypatch.setattr(access_compile, "compile_tenant", _compile)
    monkeypatch.setattr(admin_directory_users, "trigger_keycloak_ldap_full_sync", _keycloak)
    state["memory_before"] = _memory()
    yield state
    mi.reset_for_tests()
    dir_store.reset_memory_store()


def _memory() -> tuple:
    return (dict(dir_store._memory_policy), dict(dir_store._memory_snapshot), dict(dir_store._memory_drift),
            dict(dir_store._memory_groups))


def _assert_nothing_written(state: dict[str, Any]) -> None:
    assert state["redis"].writes == []          # policy, snapshot, drift, groups, index want key, generation
    assert state["mongo_writes"] == []
    assert _memory() == state["memory_before"]
    assert state["audit"] == [] and state["compiled"] == 0 and state["keycloak"] == 0
    assert state["trail"].rows == []
    assert mi.current_generation("global") == 7


async def _sync(**kw):
    args = {"selected_ou_dns": [STAFF], "selected_group_dns": [VPN], "include_users": True,
            "include_computers": True, "include_groups": True, **kw}
    return await dsvc.sync_now(ADMIN, **args)


# --- F1: a refused page fails the sync; nothing is saved --------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("dry_run", [False, True], ids=["sync", "dry-run"])
@pytest.mark.parametrize("code", F1_CODES)
@pytest.mark.parametrize("kind", ["users", "computers", "group_members", "picked_group_members"])
async def test_r2_f1_a_refused_first_page_fails_the_sync_and_saves_nothing(ad, kind, code, dry_run) -> None:
    ad["dir"].refuse[kind] = (code, 1)
    with pytest.raises(HTTPException) as err:
        await _sync(dry_run=dry_run)
    detail = err.value.detail
    if code == "noSuchObject" and kind != "picked_group_members":
        assert err.value.status_code == 409
        assert detail == {"code": "selected_ou_missing", "dn": STAFF,
                          "message": f"A selected OU no longer exists: {STAFF}"}
    else:
        # noSuchObject on the in-chain read (its base is the group's domain, not a selected OU) is not a
        # missing OU, and it is never an ldap_result: it reads "other".
        assert err.value.status_code == 502
        assert detail == {"code": "directory_read_incomplete", "dn": VPN if kind == "picked_group_members" else STAFF,
                          "search": kind, "ldap_result": "other" if code == "noSuchObject" else code,
                          "message": READ_MESSAGE}
    assert isinstance(detail["message"], str) and detail["message"].strip()
    _assert_nothing_written(ad)
    assert [e for e, _ in ad["published"]] == ([] if dry_run else ["identity.sync_failed"])


@pytest.mark.parametrize(
    ("description", "code", "want"),
    [
        ("timeLimitExceeded", 3, "timeLimitExceeded"),
        ("sizeLimitExceeded", 4, "sizeLimitExceeded"),
        ("adminLimitExceeded", 11, "adminLimitExceeded"),
        ("busy", 51, "busy"),
        ("unavailable", 52, "unavailable"),
        ("unwillingToPerform", 53, "unwillingToPerform"),
        ("insufficientAccessRights", 50, "insufficientAccessRights"),
        ("operationsError", 1, "operationsError"),
        ("BUSY ", 51, "busy"),
        ("", 51, "busy"),                          # no description: the code names it
        ("strongerAuthRequired", 8, "other"),      # a real LDAP result outside the set
        ("somethingNew", None, "other"),           # an unknown description
        ("noSuchObject", 32, "other"),             # never an ldap_result (on an OU read it is the 409)
        ("", None, "other"),                       # no LDAP result at all
        (None, None, "other"),
    ],
)
def test_r2_f1_ldap_result_is_a_closed_set(description, code, want) -> None:
    assert ldap_browse.ldap_result_name(description, code) == want


def test_r2_f1_ldap_result_names_are_the_agreed_set() -> None:
    assert set(ldap_browse.LDAP_RESULT_NAMES.values()) | {"other"} == {
        "timeLimitExceeded", "sizeLimitExceeded", "adminLimitExceeded", "busy", "unavailable",
        "unwillingToPerform", "insufficientAccessRights", "operationsError", "other"}


@pytest.mark.asyncio
async def test_r2_f1_an_unknown_result_reads_other(ad) -> None:
    ad["dir"].refuse["users"] = ("strongerAuthRequired", 1)
    with pytest.raises(HTTPException) as err:
        await _sync()
    assert err.value.status_code == 502 and err.value.detail["ldap_result"] == "other"
    _assert_nothing_written(ad)


class _SocketGone(OSError):
    """Stands in for ldap3's LDAPSocketReceiveError: the search raised, no LDAP result came back."""


@pytest.mark.asyncio
@pytest.mark.parametrize("page", [1, 2], ids=["first-page", "mid-search"])
@pytest.mark.parametrize("kind", ["users", "group_members", "picked_group_members"])
async def test_r2_f1_a_socket_error_during_a_read_is_other(ad, kind, page) -> None:
    ad["dir"].entries_db += [_user(f"u-x{i}", f"x{i}", STAFF) for i in range(ldap_browse.PAGE_SIZE + 20)]
    vpn = next(e for e in ad["dir"].entries_db if e["dn"] == VPN)
    vpn["attrs"]["member"] += [f"CN=x{i},{STAFF}" for i in range(ldap_browse.PAGE_SIZE + 20)]
    ad["dir"].raise_on[kind] = (_SocketGone("connection reset"), page)
    with pytest.raises(HTTPException) as err:
        await _sync()
    assert err.value.status_code == 502
    assert err.value.detail["code"] == "directory_read_incomplete" and err.value.detail["search"] == kind
    assert err.value.detail["ldap_result"] == "other" and err.value.detail["message"] == READ_MESSAGE
    _assert_nothing_written(ad)


@pytest.mark.asyncio
async def test_r2_f1_a_page_refused_after_the_first_is_the_same_error(ad) -> None:
    ad["dir"].entries_db += [_user(f"u-x{i}", f"x{i}", STAFF) for i in range(ldap_browse.PAGE_SIZE + 20)]
    ad["dir"].refuse["users"] = ("busy", 2)
    with pytest.raises(HTTPException) as err:
        await _sync()
    assert err.value.status_code == 502
    assert err.value.detail["code"] == "directory_read_incomplete" and err.value.detail["search"] == "users"
    assert err.value.detail["ldap_result"] == "busy"
    _assert_nothing_written(ad)


def test_r2_f1_partial_time_limit_page_is_not_taken_as_complete(ad) -> None:
    """ldap3 returns True for a timeLimitExceeded answer that carried entries: the result code decides."""
    ad["dir"].refuse["users"] = ("timeLimitExceeded", 1)
    with pytest.raises(ldap_browse.DirectoryReadIncomplete):
        ldap_browse.list_inventory_sync(**{k: v for k, v in _BIND.items() if k != "users_dn"},
                                        selected_ou_dns=[STAFF], include_users=True, include_computers=False,
                                        last_seen="t")


@pytest.mark.asyncio
async def test_r2_f1_a_refused_ou_group_read_keeps_the_old_groups(ad) -> None:
    """The OU group search is the tolerated group read: refused, the old mirrors stay (never "no groups")."""
    ad["dir"].refuse["ou_groups"] = ("busy", 1)
    result = await _sync()
    assert result.users_imported == 5
    assert dir_store._memory_groups["global"] == ad["memory_before"][3]["global"]
    assert [kw["action"] for kw in ad["audit"]] == ["directory_groups_sync_failed", "directory_ou_sync"]


@pytest.mark.asyncio
async def test_r2_f1_a_picked_group_that_is_gone_keeps_e07(ad) -> None:
    """noSuchObject on the picked group's own read: not imported, so replace_groups marks it deleted (E-07)."""
    ad["dir"].refuse["picked_group"] = ("noSuchObject", 1)
    result = await _sync(selected_group_dns=[VPN], include_groups=False)
    assert result.groups_imported == 0


@pytest.mark.asyncio
async def test_r2_f1_a_busy_picked_group_read_is_not_taken_for_gone(ad) -> None:
    ad["dir"].refuse["picked_group"] = ("busy", 1)
    await _sync(selected_group_dns=[VPN], include_groups=False)
    assert dir_store._memory_groups["global"] == ad["memory_before"][3]["global"]  # not marked deleted
    assert "directory_groups_sync_failed" in [kw["action"] for kw in ad["audit"]]


@pytest.mark.asyncio
async def test_r2_f1_a_failed_manual_sync_does_not_save_the_new_selection(ad) -> None:
    ad["dir"].refuse["users"] = ("noSuchObject", 1)
    with pytest.raises(HTTPException):
        await _sync(selected_ou_dns=[SALES])
    assert (await dir_store.load_policy("global")).selected_ou_dns == [STAFF]
    assert ("identity.sync_held", {"active": False, "removed_users": 0, "previous_users": 0}) not in ad["published"]


# --- Q3: members of picked groups (rule matching only) ----------------------------------------------


def _people() -> dict[str, InventoryRecord]:
    snap = InventorySnapshot.from_dict(dir_store._memory_snapshot["global"])
    return {u.object_guid: u for u in snap.users}


async def _index_from_store() -> None:
    snap = await dir_store.load_snapshot("global")
    groups = await dir_store.list_groups("global", members=True, include_deleted=True, unbounded=True)
    doc = mi.build_index_doc("global", snap, groups, generation=8, built_at="2026-12-24T00:00:00Z")
    mi._cache["global"] = mi.MemberIndex.from_doc(doc)  # noqa: SLF001


@pytest.mark.asyncio
async def test_r2_q3_members_outside_the_ous_are_read_in_chain_users_only(ad) -> None:
    result = await _sync()
    people = _people()
    outside = {g for g, u in people.items() if getattr(u, "source", "ou") == "picked_group"}
    assert outside == {"u-dave", "u-erin", "u-frank"}          # gina is in no picked group
    assert people["u-alice"].source == "ou"                      # an OU holds alice
    assert result.people_through_picked_groups == 3
    assert result.to_dict()["people_through_picked_groups"] == 3
    (chain,) = [c for c in ad["dir"].calls if c["kind"] == "picked_group_members"]
    assert chain["filter"] == f"(&(objectClass=user)(!(objectClass=computer))(memberOf:{IN_CHAIN_OID}:={VPN}))"
    assert chain["base"] == DOMAIN and chain["scope"] == "SUBTREE" and chain["paged_size"]
    assert sorted(chain["attributes"]) == sorted(["objectGUID", "objectSid", "sAMAccountName", "cn", "displayName",
                                                   "distinguishedName", "userAccountControl"])


@pytest.mark.asyncio
async def test_r2_q3_picked_people_keep_only_the_rule_matching_fields(ad) -> None:
    await _sync()
    dave = dir_store._memory_snapshot["global"]["users"]
    row = next(u for u in dave if u["object_guid"] == "u-dave")
    assert row == {"object_guid": "u-dave", "kind": "user", "name": "dave", "ou_dn": EXTERNAL,
                   "last_seen": row["last_seen"], "dns_hostname": "", "operating_system": "", "disabled": False,
                   "sid": "", "samaccountname": "dave", "source": "picked_group", "picked_by": [VPN],
                   "dn": f"CN=dave,{EXTERNAL}"}
    assert "mail" not in repr(dave) and "555" not in repr(dave)


@pytest.mark.asyncio
async def test_r2_q3_member_outside_the_ous_gets_the_group_block(ad) -> None:
    await _sync()
    await _index_from_store()
    vpn = "S-1-5-21-1-2-3-1002"
    dave = mi.lookup_person("global", "u-dave")
    assert dave.in_directory and vpn in dave.groups and vpn in dave.allow_groups
    frank = mi.lookup_person("global", "u-frank")              # only through a group the box did not import
    # Round 3 (in chain = full membership): VPN-Users has no truncation, so frank gets its allow too.
    assert vpn in frank.groups and vpn in frank.allow_groups
    assert mi.resolve_sam("global", "corp.example", "dave").user_guid == "u-dave"


@pytest.mark.asyncio
async def test_r2_q3_disabled_member_outside_the_ous_gets_the_block_and_no_allow(ad) -> None:
    await _sync()
    await _index_from_store()
    erin = mi.lookup_person("global", "u-erin")
    assert erin.reason == "disabled" and erin.in_directory is True
    assert "S-1-5-21-1-2-3-1002" in erin.groups and erin.allow_groups == () and erin.allows_apply is False


@pytest.mark.asyncio
async def test_r2_q3_unpick_removes_them_at_the_next_sync(ad) -> None:
    await _sync()
    result = await _sync(selected_group_dns=[])
    assert set(_people()) == {"u-alice", "u-bob"}
    assert result.people_through_picked_groups == 0


@pytest.mark.asyncio
async def test_r2_q3_unpick_keeps_people_another_pick_still_holds(ad) -> None:
    ad["dir"].entries_db.append(_group(VPN2, [f"CN=dave,{EXTERNAL}"], n=4))
    await _sync(selected_group_dns=[VPN, VPN2])
    assert _people()["u-dave"].picked_by == [VPN, VPN2]
    await _sync(selected_group_dns=[VPN2])
    people = _people()
    assert "u-dave" in people and people["u-dave"].picked_by == [VPN2]
    assert "u-erin" not in people and "u-frank" not in people


@pytest.mark.asyncio
async def test_r2_q3_unpick_keeps_people_a_selected_ou_still_holds(ad) -> None:
    await _sync()
    await _sync(selected_ou_dns=[STAFF, EXTERNAL], selected_group_dns=[])
    people = _people()
    assert {"u-dave", "u-erin", "u-frank", "u-gina"} <= set(people)
    assert all(u.source == "ou" for u in people.values())


@pytest.mark.asyncio
async def test_r2_q3_refused_in_chain_page_keeps_the_old_snapshot(ad) -> None:
    await _sync()
    ad["memory_before"] = _memory()
    ad["redis"].writes.clear()
    ad["mongo_writes"].clear()
    ad["audit"].clear()
    ad["compiled"] = ad["keycloak"] = 0
    ad["dir"].refuse["picked_group_members"] = ("timeLimitExceeded", 1)
    with pytest.raises(HTTPException) as err:
        await _sync()
    assert err.value.detail["search"] == "picked_group_members"
    assert ad["redis"].writes == [] and ad["mongo_writes"] == [] and _memory() == ad["memory_before"]
    assert {"u-dave", "u-erin", "u-frank"} <= set(_people())


@pytest.mark.asyncio
async def test_r2_q3_preview_counts_people_through_picked_groups(ad) -> None:
    preview = (await _sync(dry_run=True)).to_dict()
    assert preview["people_through_picked_groups"] == 3
    assert preview["people"] == 5                                # alice, bob + dave, erin, frank
    _assert_nothing_written(ad)


@pytest.mark.asyncio
async def test_r2_q3_mass_removal_hold_counts_them(ad) -> None:
    ad["dir"].entries_db += [_user(f"u-ext{i}", f"ext{i}", EXTERNAL) for i in range(10)]
    vpn = next(e for e in ad["dir"].entries_db if e["dn"] == VPN)
    vpn["attrs"]["member"] += [f"CN=ext{i},{EXTERNAL}" for i in range(10)]
    await _sync()                                                # 2 OU people + 13 through VPN-Users
    await dir_store.save_policy("global", SyncPolicy(selected_ou_dns=[STAFF], include_users=True,
                                                     include_computers=True, include_groups=True))
    reconciler = Identity(tenant_id="global", user_id="directory-reconciler", claims={})
    with pytest.raises(HTTPException) as err:
        await dsvc.sync_now(reconciler, auto=True)
    assert err.value.status_code == 409 and "13 of 15" in str(err.value.detail)


@pytest.mark.asyncio
async def test_r2_q3_no_console_account_is_written(ad) -> None:
    await _sync()
    assert ad["admin_user_writes"] == []
    assert not [w for w in ad["mongo_writes"] if w[0] == "admin_users"]


@pytest.mark.asyncio
async def test_r2_q3_off_when_people_are_not_imported(ad) -> None:
    await _sync(include_users=False)
    assert not [c for c in ad["dir"].calls if c["kind"] == "picked_group_members"]


# --- F3: the dry run names each picked group's unplaced members -------------------------------------


@pytest.mark.asyncio
async def test_r2_f3_preview_gives_unresolved_members_per_picked_group(ad) -> None:
    preview = (await _sync(dry_run=True)).to_dict()
    # VPN-Users: alice (OU), dave and erin (through the pick) are placed; VPN-Contractors is not imported.
    # Round 3b: the DN-only group read finds it is a group, so it is counted apart (and its people are
    # matched through the pick's in-chain read: covered).
    assert preview["picked_groups"] == [{"dn": VPN, "name": "VPN-Users", "members_unresolved": 0,
                                         "nested_groups_not_imported": 1, "nested_groups_covered": True,
                                         "members_unresolved_exact": True,
                                         "members_unresolved_inexact_reason": None}]


@pytest.mark.asyncio
async def test_r2_f3_preview_does_not_invent_a_count_for_an_unread_group(ad) -> None:
    ad["dir"].refuse["picked_group"] = ("noSuchObject", 1)
    preview = (await _sync(dry_run=True, include_groups=False)).to_dict()
    assert preview["picked_groups"] == [{"dn": VPN, "name": "", "members_unresolved": None,
                                         "nested_groups_not_imported": None, "nested_groups_covered": None,
                                         "members_unresolved_exact": None,
                                         "members_unresolved_inexact_reason": None}]


# --- F4: NetBIOS names through the forest's crossRef map --------------------------------------------


def _inventory(conn: _Directory, monkeypatch, **kw):
    _patch_ldap(monkeypatch, conn)
    args = {**{k: v for k, v in _BIND.items() if k != "users_dn"}, "selected_ou_dns": [STAFF],
            "include_users": True, "include_computers": False, "last_seen": "t", **kw}
    return ldap_browse.list_inventory_sync(**args)


def test_r2_f4_cross_refs_give_the_netbios_map(monkeypatch) -> None:
    child = _cross_ref("EMEA", "emea.corp.example")
    conn = _Directory(_corp(extra=[child]))
    read = _inventory(conn, monkeypatch)
    assert getattr(read, "netbios_to_dns", None) == {"corp": "corp.example", "emea": "emea.corp.example"}
    (call,) = [c for c in conn.calls if c["kind"] == "cross_ref"]
    assert call["base"] == PARTITIONS and call["scope"] == "LEVEL"
    assert call["filter"] == "(&(objectClass=crossRef)(nETBIOSName=*))"
    assert sorted(call["attributes"]) == ["dnsRoot", "nETBIOSName"]
    users, _ = read
    assert {u.name for u in users} == {"alice", "bob"}


def test_r2_f4_the_partitions_base_comes_from_root_dse_never_a_guess(monkeypatch) -> None:
    forest = "CN=Configuration,DC=example"
    conn = _Directory(_corp(), root_dse={"configurationNamingContext": forest})
    _inventory(conn, monkeypatch)
    (call,) = [c for c in conn.calls if c["kind"] == "cross_ref"]
    assert call["base"] == f"CN=Partitions,{forest}"


@pytest.mark.parametrize("broken", ["no_root_dse_value", "root_dse_refused", "cross_ref_refused"])
def test_r2_f4_unreadable_map_is_empty_and_never_fails_the_import(monkeypatch, broken) -> None:
    conn = _Directory(_corp(), root_dse={} if broken == "no_root_dse_value" else None)
    if broken == "root_dse_refused":
        conn.refuse["root_dse"] = ("insufficientAccessRights", 1)
    if broken == "cross_ref_refused":
        conn.refuse["cross_ref"] = ("insufficientAccessRights", 1)
    read = _inventory(conn, monkeypatch)
    assert getattr(read, "netbios_to_dns", None) == {}
    users, _ = read
    assert {u.name for u in users} == {"alice", "bob"}


@pytest.mark.asyncio
async def test_r2_f4_the_sync_keeps_the_map_in_the_snapshot(ad) -> None:
    await _sync()
    assert dir_store._memory_snapshot["global"]["netbios_to_dns"] == {"corp": "corp.example"}


@pytest.mark.asyncio
async def test_r2_f4_a_refused_map_read_does_not_fail_the_sync(ad) -> None:
    ad["dir"].refuse["cross_ref"] = ("insufficientAccessRights", 1)
    result = await _sync()
    assert result.users_imported == 5
    assert dir_store._memory_snapshot["global"]["netbios_to_dns"] == {}


# --- F5: PUT /admin/directory/sync-policy is a guarded admin change ----------------------------------


class _DownColl(MemColl):
    async def insert_one(self, doc, **_k):
        raise RuntimeError("audit store down")


@pytest.fixture
def policy_api(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.admin_identity import get_admin_identity

    dir_store.reset_memory_store()
    monkeypatch.setattr(database_mod, "redis_client", None)
    coll, meta = MemColl(), MemMeta()
    monkeypatch.setattr(database_mod, "admin_audit_collection", coll)
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", meta)
    monkeypatch.setattr(config_mod, "TRUST_PROXY_CLIENT_IP", False)
    monkeypatch.setattr(database_mod, "background_leader", False)  # no checkpoint writer task in this test
    dir_store._memory_policy["global"] = SyncPolicy(selected_ou_dns=[STAFF, SALES], include_users=True,
                                                    include_computers=True, include_groups=False,
                                                    selected_group_dns=[FINANCE]).to_dict()
    # Round 6: the policy is saved to Mongo or not at all, and read from it, so the fixture keeps one there.
    policy_coll = FakePolicyCollection({"global": dict(dir_store._memory_policy["global"])})
    monkeypatch.setattr(database_mod, "authenticated_collection",
                        lambda name: policy_coll if name == dir_store.POLICY_COLLECTION else None)

    async def _bind():
        return dict(_BIND)

    monkeypatch.setattr(dir_routes.service, "_load_federation_bind", _bind)
    app = FastAPI()
    app.include_router(dir_routes.router)
    app.dependency_overrides[get_admin_identity] = lambda: Identity(
        tenant_id="global", user_id="ana", claims={"roles": ["admin"]}, roles=["admin"])
    yield TestClient(app), coll
    dir_store.reset_memory_store()


_NEW_POLICY = {"selected_ou_dns": [STAFF, EXTERNAL], "include_users": True, "include_computers": False,
               "include_groups": True, "selected_group_dns": [VPN]}


def test_r2_f5_put_writes_the_policy_change_row(policy_api) -> None:
    client, coll = policy_api
    r = client.put("/admin/directory/sync-policy", json=_NEW_POLICY)
    assert r.status_code == 200, r.text
    change = {
        "ou_dns_added": [EXTERNAL], "ou_dns_removed": [SALES],
        "group_dns_added": [VPN], "group_dns_removed": [FINANCE],
        "include_before": {"users": True, "computers": True, "groups": False},
        "include_after": {"users": True, "computers": False, "groups": True},
        "source_ip": "testclient",
    }
    assert [(row["action"], row["user_id"], row["tenant_id"]) for row in coll.rows] == [
        ("directory_sync_policy.updated", "ana", "global")] * 2
    assert coll.rows[0]["details"] == {**change, "state": "started"}
    assert coll.rows[1]["details"] == {**change, "state": "completed"}
    assert dir_store._memory_policy["global"]["selected_group_dns"] == [VPN]


def test_r2_f5_trail_down_leaves_the_policy_unchanged(policy_api, monkeypatch) -> None:
    client, _coll = policy_api
    before = dict(dir_store._memory_policy["global"])
    monkeypatch.setattr(database_mod, "admin_audit_collection", _DownColl())
    r = client.put("/admin/directory/sync-policy", json=_NEW_POLICY)
    assert r.status_code == 503
    assert dir_store._memory_policy["global"] == before


def test_r2_f5_a_refused_policy_writes_no_row(policy_api) -> None:
    client, coll = policy_api
    r = client.put("/admin/directory/sync-policy", json={**_NEW_POLICY, "selected_group_dns": [STAFF]})
    assert r.status_code == 422
    assert coll.rows == []
