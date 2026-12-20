"""LDAP computer search base fallback (no live directory)."""

from __future__ import annotations

import sys
import types
from types import SimpleNamespace

from sidecar.app.admin_keycloak_ldap import _ldap_list_computers_sync


class _FakeConn:
    def __init__(self, script: list[dict]) -> None:
        self.script = list(script)
        self.entries: list = []
        self.result: dict = {}
        self.last_error = None
        self.searches: list[str] = []
        self.bound = False

    def open(self) -> None:
        return None

    def bind(self) -> bool:
        self.bound = True
        return True

    def unbind(self) -> None:
        return None

    def search(self, *, search_base: str, **_kwargs) -> bool:
        self.searches.append(search_base)
        step = self.script.pop(0)
        self.result = dict(step.get("result") or {})
        self.entries = list(step.get("entries") or [])
        self.last_error = step.get("last_error")
        return bool(step.get("ok"))


def _patch_ldap(monkeypatch, conn: _FakeConn) -> None:
    mod = types.ModuleType("ldap3")
    mod.SUBTREE = 2
    mod.NONE = 0
    mod.SIMPLE = "SIMPLE"
    mod.Tls = lambda **kwargs: SimpleNamespace(**kwargs)
    mod.Server = lambda *args, **kwargs: object()
    mod.Connection = lambda *args, **kwargs: conn
    utils = types.ModuleType("ldap3.utils")
    conv = types.ModuleType("ldap3.utils.conv")
    conv.escape_filter_chars = lambda value: value
    utils.conv = conv
    mod.utils = utils
    monkeypatch.setitem(sys.modules, "ldap3", mod)
    monkeypatch.setitem(sys.modules, "ldap3.utils", utils)
    monkeypatch.setitem(sys.modules, "ldap3.utils.conv", conv)


def _call(conn: _FakeConn):
    return _ldap_list_computers_sync(
        connection_url="ldap://192.168.122.20:389",
        bind_dn="CN=Administrator,CN=Users,DC=corp,DC=local",
        bind_password="secret",
        users_dn="OU=Users,OU=Amastan-Lab,DC=corp,DC=amastan,DC=local",
        use_start_tls=False,
    )


def test_missing_ou_falls_back_to_cn_computers(monkeypatch) -> None:
    entry = SimpleNamespace(
        cn="WINVM01",
        dNSHostName="winvm01.corp.amastan.local",
        operatingSystem="Windows",
        operatingSystemVersion="11",
    )
    conn = _FakeConn(
        [
            {"ok": False, "result": {"result": 32, "description": "noSuchObject"}},
            {"ok": True, "result": {"result": 0, "description": "success"}, "entries": [entry]},
        ]
    )
    _patch_ldap(monkeypatch, conn)
    found = _call(conn)
    assert conn.searches[0].startswith("OU=Computers,")
    assert conn.searches[1] == "CN=Computers,DC=corp,DC=amastan,DC=local"
    assert found.computers_dn_source == "cn_computers"
    assert found.computers_dn == "CN=Computers,DC=corp,DC=amastan,DC=local"
    assert found.warning is None
    assert found.rows[0]["name"] == "WINVM01"
    assert found.rows[0]["operating_system"] == "Windows 11"


def test_both_bases_missing_returns_empty_warning(monkeypatch) -> None:
    conn = _FakeConn(
        [
            {"ok": False, "result": {"result": 32, "description": "noSuchObject"}},
            {"ok": False, "result": {"result": 32, "description": "noSuchObject"}},
        ]
    )
    _patch_ldap(monkeypatch, conn)
    found = _call(conn)
    assert found.rows == []
    assert found.computers_dn_source == "inferred"
    assert found.warning and "also tried CN=Computers" in found.warning


def test_empty_ou_is_not_an_error(monkeypatch) -> None:
    conn = _FakeConn([{"ok": True, "result": {"result": 0, "description": "success"}, "entries": []}])
    _patch_ldap(monkeypatch, conn)
    found = _call(conn)
    assert found.rows == []
    assert found.warning and "no computer objects" in found.warning
    assert found.computers_dn_source == "inferred"
    assert len(conn.searches) == 1


def test_ldap3_false_on_empty_success_is_not_an_error(monkeypatch) -> None:
    conn = _FakeConn([{"ok": False, "result": {"result": 0, "description": "success"}, "entries": []}])
    _patch_ldap(monkeypatch, conn)
    found = _call(conn)
    assert found.rows == []
    assert found.computers_dn_source == "inferred"
    assert len(conn.searches) == 1


def test_bind_failure_still_raises(monkeypatch) -> None:
    class _NoBind(_FakeConn):
        def bind(self) -> bool:
            self.last_error = "invalidCredentials"
            return False

    conn = _NoBind([])
    _patch_ldap(monkeypatch, conn)
    try:
        _call(conn)
    except RuntimeError as exc:
        assert "invalidCredentials" in str(exc)
    else:
        raise AssertionError("bind failure must raise")
