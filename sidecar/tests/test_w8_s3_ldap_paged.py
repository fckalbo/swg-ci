"""W8 slice 3 (plan R4, E-12): directory import pages through big OUs instead of cutting them at 500.

Before: every inventory and group search ran with ``size_limit=500`` (``ldap_browse.py``), so an OU
with more entries was imported short and nobody was told. Now each search uses the simple paged
results control (RFC 2696) and keeps asking until the directory returns no cookie. The fake below
serves pages the way ldap3 2.9 reports them: ``conn.result["controls"][OID]["value"]["cookie"]``.
"""

from __future__ import annotations

import sys
import types
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from sidecar.app.directory_sync import ldap_browse
from sidecar.app.directory_sync.models import MEMBER_CAP

PAGED_OID = "1.2.840.113556.1.4.319"
DOMAIN = "DC=corp,DC=example"
STAFF = f"OU=Staff,{DOMAIN}"
SALES = f"OU=Sales,{DOMAIN}"
GROUPS = f"OU=Groups,{DOMAIN}"

_USERS_FILTER = "(&(objectClass=user)(!(objectClass=computer)))"


def _guid(n: int, ns: str = "u") -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{ns}{n}.corp.example"))


def _user(n: int, ou: str = STAFF, *, uac: str = "512") -> dict[str, Any]:
    dn = f"CN=user{n},{ou}"
    return {
        "kind": "user",
        "dn": dn,
        "attrs": {
            "objectGUID": _guid(n),
            "cn": f"user{n}",
            "sAMAccountName": f"user{n}",
            "distinguishedName": dn,
            "userAccountControl": uac,
        },
    }


def _computer(n: int, ou: str = STAFF) -> dict[str, Any]:
    dn = f"CN=PC{n},{ou}"
    return {
        "kind": "computer",
        "dn": dn,
        "attrs": {"objectGUID": _guid(n, "c"), "cn": f"PC{n}", "distinguishedName": dn, "dNSHostName": f"pc{n}"},
    }


def _group(name: str, members: list[str], ou: str = GROUPS, *, n: int = 1) -> dict[str, Any]:
    dn = f"CN={name},{ou}"
    return {
        "kind": "group",
        "dn": dn,
        "attrs": {
            "objectGUID": _guid(n, f"g-{name}"),
            "objectSid": f"S-1-5-21-1-2-3-{1000 + n}",
            "cn": name,
            "sAMAccountName": name,
            "distinguishedName": dn,
            "member": members,
            "groupType": "-2147483646",
        },
    }


class _PagedConn:
    """ldap3 Connection stand-in that honours paged_size / paged_cookie (and records each call)."""

    def __init__(self, directory: list[dict[str, Any]], *, fail_page: int | None = None,
                 server_page_cap: int | None = None) -> None:
        self.directory = directory
        self.fail_page = fail_page
        self.server_page_cap = server_page_cap
        self.calls: list[dict[str, Any]] = []
        self.entries: list[Any] = []
        self.result: dict[str, Any] = {}
        self.last_error = None
        self._page_no = 0

    def open(self) -> None:
        return None

    def bind(self) -> bool:
        return True

    def unbind(self) -> None:
        return None

    def _match(self, entry: dict[str, Any], *, search_base: str, search_filter: str, search_scope: Any) -> bool:
        base = search_base.casefold()
        dn = entry["dn"].casefold()
        if search_scope == "BASE":
            if dn != base:
                return False
        elif not (dn == base or dn.endswith("," + base)):
            return False
        if search_filter == _USERS_FILTER:
            return entry["kind"] == "user"
        if search_filter == "(objectClass=computer)":
            return entry["kind"] == "computer"
        if search_filter == "(objectClass=group)":
            return entry["kind"] == "group"
        if "organizationalUnit" in search_filter:
            return entry["kind"] == "ou"
        return False

    def search(self, *, search_base: str, search_filter: str, search_scope: Any = None, attributes=None,
               size_limit: int = 0, time_limit: int = 0, paged_size: int | None = None,
               paged_cookie: Any = None, **_kw) -> bool:
        self.calls.append({"base": search_base, "filter": search_filter, "scope": search_scope,
                           "size_limit": size_limit, "paged_size": paged_size, "cookie": paged_cookie})
        self._page_no += 1
        if self.fail_page is not None and self._page_no == self.fail_page:
            self.entries = []
            self.result = {"result": 51, "description": "busy"}
            self.last_error = "busy"
            return False
        rows = [e for e in self.directory
                if self._match(e, search_base=search_base, search_filter=search_filter, search_scope=search_scope)]
        if size_limit:
            rows = rows[:size_limit]
        start = int(paged_cookie.decode()) if paged_cookie else 0
        size = paged_size or len(rows) or 1
        if self.server_page_cap:
            size = min(size, self.server_page_cap)
        page = rows[start:start + size] if paged_size else rows
        nxt = start + size
        cookie = str(nxt).encode() if paged_size and nxt < len(rows) else b""
        self.entries = [SimpleNamespace(**e["attrs"]) for e in page]
        self.result = {"result": 0, "description": "success"}
        if paged_size:
            self.result["controls"] = {PAGED_OID: {"value": {"size": 0, "cookie": cookie}}}
        return True


def _patch_ldap(monkeypatch: pytest.MonkeyPatch, conn: _PagedConn) -> None:
    mod = types.ModuleType("ldap3")
    mod.SUBTREE = "SUBTREE"
    mod.BASE = "BASE"
    mod.NONE = "NONE"
    mod.SIMPLE = "SIMPLE"
    mod.Tls = lambda **kwargs: SimpleNamespace(**kwargs)
    mod.Server = lambda *args, **kwargs: object()
    mod.Connection = lambda *args, **kwargs: conn
    monkeypatch.setitem(sys.modules, "ldap3", mod)


_BIND = {"connection_url": "ldap://dc01.corp.example:389", "bind_dn": f"CN=svc,{STAFF}",
         "bind_password": "fixture-not-a-secret", "use_start_tls": False}


def _inventory(**kw):
    args = {**_BIND, "selected_ou_dns": [STAFF], "include_users": True, "include_computers": True,
            "last_seen": "2026-12-24T00:00:00Z", **kw}
    return ldap_browse.list_inventory_sync(**args)


def _groups(**kw):
    args = {**_BIND, "selected_ou_dns": [STAFF, GROUPS], "synced_at": "2026-12-24T00:00:00Z", **kw}
    return ldap_browse.list_groups_sync(**args)


# --- paged search -------------------------------------------------------------------------------


def test_t_s_12_paged_inventory_returns_more_than_500_users(monkeypatch) -> None:
    directory = [_user(i) for i in range(1234)] + [_computer(i) for i in range(777)]
    conn = _PagedConn(directory)
    _patch_ldap(monkeypatch, conn)
    users, computers = _inventory()
    assert len(users) == 1234
    assert len(computers) == 777
    # Every search asked for pages; none carried the old 500 cut.
    assert all(c["paged_size"] for c in conn.calls), conn.calls
    assert all(not c["size_limit"] or c["size_limit"] > 500 for c in conn.calls), conn.calls
    assert len([c for c in conn.calls if c["filter"] == _USERS_FILTER]) >= 3  # 1234 needs at least 3 pages


def test_t_s_12_paged_search_follows_a_smaller_server_page(monkeypatch) -> None:
    """AD caps a page at MaxPageSize (1000 by default, lower on some boxes): follow the cookie, whatever the page."""
    conn = _PagedConn([_user(i) for i in range(620)], server_page_cap=100)
    _patch_ldap(monkeypatch, conn)
    users, _ = _inventory(include_computers=False)
    assert len(users) == 620


def test_t_s_12_a_page_failing_after_the_first_raises_never_a_partial_import(monkeypatch) -> None:
    conn = _PagedConn([_user(i) for i in range(1200)], fail_page=2)
    _patch_ldap(monkeypatch, conn)
    with pytest.raises(RuntimeError, match="paged"):
        _inventory(include_computers=False)


def test_inventory_users_carry_their_sam_account_name(monkeypatch) -> None:
    conn = _PagedConn([_user(1)])
    _patch_ldap(monkeypatch, conn)
    users, _ = _inventory(include_computers=False)
    assert users[0].samaccountname == "user1"
    assert users[0].name == "user1"


def test_t_s_12_ou_browse_pages_too(monkeypatch) -> None:
    ous = [{"kind": "ou", "dn": f"OU=Site{i},{DOMAIN}",
            "attrs": {"distinguishedName": f"OU=Site{i},{DOMAIN}", "name": f"Site{i}",
                      "objectClass": ["top", "organizationalUnit"]}} for i in range(640)]
    conn = _PagedConn(ous)
    _patch_ldap(monkeypatch, conn)
    tree = ldap_browse.browse_ous_sync(**_BIND, users_dn=STAFF)
    assert len(tree) == 640


def test_t_s_12_ou_browse_refused_first_page_still_raises(monkeypatch) -> None:
    conn = _PagedConn([], fail_page=1)
    _patch_ldap(monkeypatch, conn)
    with pytest.raises(RuntimeError):
        ldap_browse.browse_ous_sync(**_BIND, users_dn=STAFF)


# --- groups -------------------------------------------------------------------------------------


def test_t_s_12_paged_groups_resolve_members_beyond_the_first_500_users(monkeypatch) -> None:
    users = [_user(i) for i in range(900)]
    late = users[850]["dn"]
    groups = [_group(f"Team{i}", [late], n=i) for i in range(700)]
    conn = _PagedConn(users + groups)
    _patch_ldap(monkeypatch, conn)
    out = _groups()
    assert len(out) == 700
    assert all(g.member_user_guids == [_guid(850)] for g in out)


def test_t_s_12_group_over_5000_members_is_truncated_with_known_and_total(monkeypatch) -> None:
    members = [f"CN=user{i},{STAFF}" for i in range(MEMBER_CAP + 250)]
    conn = _PagedConn([_user(i) for i in range(10)] + [_group("Everyone-Big", members)])
    _patch_ldap(monkeypatch, conn)
    (big,) = _groups()
    assert big.truncated is True
    assert len(big.member_dns) == MEMBER_CAP
    assert big.member_count == MEMBER_CAP + 250


def test_groups_resolve_users_from_an_ou_listed_after_the_group_ou(monkeypatch) -> None:
    """Members living in an OU selected after the groups OU still get their GUID (the user pass runs first)."""
    users = [_user(1, SALES)]
    conn = _PagedConn(users + [_group("Sales-Team", [users[0]["dn"]])])
    _patch_ldap(monkeypatch, conn)
    (g,) = _groups(selected_ou_dns=[GROUPS, SALES])
    assert g.member_user_guids == [_guid(1)]


def test_picked_group_outside_the_ous_is_read_by_base_search(monkeypatch) -> None:
    elsewhere = f"OU=Security,{DOMAIN}"
    u = _user(3)
    picked = _group("VPN-Users", [u["dn"]], ou=elsewhere, n=77)
    conn = _PagedConn([u, picked, _group("Other", [u["dn"]], ou=elsewhere, n=78)])
    _patch_ldap(monkeypatch, conn)
    out = _groups(selected_ou_dns=[STAFF], include_ou_groups=False, selected_group_dns=[picked["dn"]])
    assert [g.cn for g in out] == ["VPN-Users"]
    assert out[0].member_user_guids == [_guid(3)]
    base_calls = [c for c in conn.calls if c["scope"] == "BASE"]
    assert [c["base"] for c in base_calls] == [picked["dn"]]


def test_picked_group_missing_in_the_directory_is_not_imported(monkeypatch) -> None:
    conn = _PagedConn([_user(1)])
    _patch_ldap(monkeypatch, conn)
    out = _groups(selected_ou_dns=[STAFF], include_ou_groups=False,
                  selected_group_dns=[f"CN=Gone,{GROUPS}"])
    assert out == []


def test_picked_group_already_under_an_ou_is_listed_once(monkeypatch) -> None:
    g = _group("Finance", [], n=5)
    conn = _PagedConn([g])
    _patch_ldap(monkeypatch, conn)
    out = _groups(selected_group_dns=[g["dn"]])
    assert [x.cn for x in out] == ["Finance"]
