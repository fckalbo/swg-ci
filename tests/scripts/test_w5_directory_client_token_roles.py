"""W5 lab sitting: the directory client's token must carry its realm-management roles.

The directory client is created with fullScopeAllowed=False (least privilege). Keycloak then puts a
client role into a client_credentials token only when the service account holds it AND the client's
scope mappings include it. Before this fix only the service account was granted the roles, so the
token carried none and every Directory call (realm lookup, LDAP save) got 403 from Keycloak.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/identity/keycloak_configure_ai_swg.py"
BASE = "http://keycloak:8080"
REALM = "ai-swg"
API = f"{BASE}/admin/realms/{REALM}"
WANT = {"manage-realm", "manage-users", "view-users", "query-users", "query-groups", "view-realm"}


def _load():
    spec = importlib.util.spec_from_file_location("keycloak_configure_ai_swg_w5", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeKeycloak:
    """Just enough of the Keycloak admin API for ensure_directory_client, plus Keycloak's token rule."""

    def __init__(self, existing_client: bool) -> None:
        self.clients: dict[str, dict] = {}
        if existing_client:
            self.clients["dir-1"] = {"id": "dir-1", "clientId": "ai-swg-directory", "fullScopeAllowed": False}
        self.rm_roles = [{"id": f"r-{n}", "name": n} for n in sorted(WANT | {"realm-admin", "impersonation"})]
        self.sa_roles: set[str] = set()
        self.scope_roles: set[str] = set()

    def req(self, url: str, method: str, *, token=None, data=None):
        path = url.split("?", 1)[0]
        if path == f"{API}/clients" and method == "GET":
            if "clientId=realm-management" in url:
                return 200, json.dumps([{"id": "rm-1", "clientId": "realm-management"}])
            return 200, json.dumps(list(self.clients.values()))
        if path == f"{API}/clients" and method == "POST":
            self.clients["dir-1"] = {"id": "dir-1", **data}
            return 201, ""
        if path == f"{API}/clients/dir-1" and method == "PUT":
            self.clients["dir-1"] = data
            return 204, ""
        if path == f"{API}/clients/dir-1/service-account-user" and method == "GET":
            return 200, json.dumps({"id": "sa-1"})
        if path == f"{API}/clients/rm-1/roles" and method == "GET":
            return 200, json.dumps(self.rm_roles)
        if path == f"{API}/users/sa-1/role-mappings/clients/rm-1" and method == "POST":
            self.sa_roles |= {r["name"] for r in data}
            return 204, ""
        if path == f"{API}/clients/dir-1/scope-mappings/clients/rm-1" and method == "POST":
            self.scope_roles |= {r["name"] for r in data}
            return 204, ""
        return 404, f"unexpected {method} {path}"

    def token_roles(self) -> set[str]:
        client = self.clients["dir-1"]
        if client.get("fullScopeAllowed", True):
            return set(self.sa_roles)
        return self.sa_roles & self.scope_roles


@pytest.mark.parametrize("existing_client", [False, True], ids=["new-install", "upgrade"])
def test_directory_token_carries_realm_management_roles(monkeypatch, existing_client):
    mod = _load()
    kc = FakeKeycloak(existing_client)
    monkeypatch.setattr(mod, "_req", kc.req)
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "fixture-directory-secret")
    monkeypatch.delenv("KEYCLOAK_DIRECTORY_CLIENT_ID", raising=False)

    mod.ensure_directory_client(BASE, "fixture-admin-token", REALM)

    assert kc.clients["dir-1"]["fullScopeAllowed"] is False, "least privilege: full scope stays off"
    assert kc.sa_roles == WANT
    assert kc.token_roles() == WANT, (
        "the directory client's token must carry exactly its realm-management roles; "
        f"got {sorted(kc.token_roles())} (scope mappings {sorted(kc.scope_roles)})"
    )


def test_scope_mapping_failure_stops_the_init(monkeypatch):
    mod = _load()
    kc = FakeKeycloak(existing_client=False)
    real = kc.req

    def refuse_scope(url, method, **kw):
        if "/scope-mappings/" in url:
            return 403, "forbidden"
        return real(url, method, **kw)

    monkeypatch.setattr(mod, "_req", refuse_scope)
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "fixture-directory-secret")
    with pytest.raises(SystemExit) as exc:
        mod.ensure_directory_client(BASE, "fixture-admin-token", REALM)
    assert "scope" in str(exc.value).lower()
    assert "fixture-directory-secret" not in str(exc.value)
