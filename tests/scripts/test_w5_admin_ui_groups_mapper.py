"""F4 (W5 lab sitting): the admin-ui client must put the user's directory groups in its tokens.

The console role map (sidecar/app/identity/console_role_map.py) turns names in the verified ``groups``
claim into console roles. Nothing created that claim: the sidecar's directory client cannot see the
admin-ui client (Keycloak 25.0.6 answers its GET /clients?clientId=admin-ui with 200 [] on lab1), so its
attempt always ended in client_not_found. keycloak-init runs as the master admin: it owns the mapper.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/identity/keycloak_configure_ai_swg.py"
BASE = "http://keycloak:8080"
REALM = "ai-swg"
API = f"{BASE}/admin/realms/{REALM}"
CLIENT = "aui-1"

# What the console role map needs from Keycloak 25: group names (not /paths) in the claim it reads,
# in the access token the sidecar verifies, the ID token and userinfo.
WANT_CONFIG = {
    "claim.name": "groups",
    "full.path": "false",
    "access.token.claim": "true",
    "id.token.claim": "true",
    "userinfo.token.claim": "true",
}


def _load():
    spec = importlib.util.spec_from_file_location("keycloak_configure_ai_swg_f4", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeKeycloak:
    """The admin REST calls main() makes for realm, role and admin-ui client (master admin token).

    W9-4 (setup only): main() also ensures the broker static objects on every run (design w9-4 §3.1):
    the first-broker-login flow with its one execution, and the user-profile attribute. The fake
    keeps them in memory like the mappers; none of them is a 'groups' mapper.
    """

    def __init__(self, *, client_exists: bool, mappers: list[dict] | None = None, refuse_groups: bool = False):
        self.client_exists = client_exists
        self.mappers: dict[str, dict] = {m["id"]: dict(m) for m in (mappers or [])}
        self.refuse_groups = refuse_groups
        self.calls: list[tuple[str, str, object]] = []
        self._n = 0
        self.flows: list[dict] = []
        self.executions: dict[str, list[dict]] = {}
        self.profile: dict = {"attributes": []}

    def _new_id(self) -> str:
        self._n += 1
        return f"m-new-{self._n}"

    def req(self, url: str, method: str, *, token=None, data=None):
        self.calls.append((method, url, data))
        path = url.split("?", 1)[0]
        if path == API and method == "GET":
            return 200, json.dumps({"realm": REALM, "ssoSessionIdleTimeout": 1800, "sslRequired": "external"})
        if path == API and method == "PUT":
            return 204, ""
        if path == f"{API}/roles/superadmin" and method == "GET":
            return 200, json.dumps({"name": "superadmin"})
        if path == f"{API}/clients" and method == "GET":
            if not self.client_exists:
                return 200, "[]"
            return 200, json.dumps([{"id": CLIENT, "clientId": "admin-ui", "directAccessGrantsEnabled": False,
                                     "attributes": {"use.refresh.tokens": "true"}}])
        if path == f"{API}/clients" and method == "POST":
            self.client_exists = True
            return 201, ""
        if path == f"{API}/clients/{CLIENT}" and method == "PUT":
            return 204, ""
        models = f"{API}/clients/{CLIENT}/protocol-mappers/models"
        if path == models and method == "GET":
            return 200, json.dumps(list(self.mappers.values()))
        if path == models and method == "POST":
            if self.refuse_groups and data.get("name") == "groups":
                return 409, '{"errorMessage":"refused by the fixture"}'
            mid = self._new_id()
            self.mappers[mid] = {"id": mid, **data}
            return 201, ""
        if path.startswith(models + "/"):
            mid = path.rsplit("/", 1)[1]
            if method == "PUT":
                if self.refuse_groups:
                    return 400, '{"errorMessage":"refused by the fixture"}'
                assert data.get("id") == mid, "PUT body must name the mapper it replaces"
                self.mappers[mid] = dict(data)
                return 204, ""
            if method == "DELETE":
                self.mappers.pop(mid, None)
                return 204, ""
        flows = f"{API}/authentication/flows"
        if path == flows and method == "GET":
            return 200, json.dumps(self.flows)
        if path == flows and method == "POST":
            self.flows.append({"id": self._new_id(), **data})
            self.executions.setdefault(data["alias"], [])
            return 201, ""
        if path.startswith(flows + "/") and "/executions" in path:
            alias = urllib.parse.unquote(path[len(flows) + 1:].split("/", 1)[0])
            execs = self.executions.setdefault(alias, [])
            if path.endswith("/executions") and method == "GET":
                return 200, json.dumps(execs)
            if path.endswith("/executions/execution") and method == "POST":
                execs.append({"id": self._new_id(), "providerId": data["provider"], "requirement": "DISABLED"})
                return 201, ""
            if path.endswith("/executions") and method == "PUT":
                for e in execs:
                    if e["id"] == data.get("id"):
                        e.update(data)
                return 204, ""
        if path == f"{API}/users/profile" and method == "GET":
            return 200, json.dumps(self.profile)
        if path == f"{API}/users/profile" and method == "PUT":
            self.profile = dict(data)
            return 200, ""
        return 404, f"unexpected {method} {path}"

    def groups_mappers(self) -> list[dict]:
        return [m for m in self.mappers.values() if m.get("name") == "groups"]

    def writes_to_groups(self) -> list[tuple[str, str, object]]:
        out = []
        for method, url, data in self.calls:
            if method in ("POST", "PUT", "DELETE") and "/protocol-mappers/models" in url:
                name = (data or {}).get("name") if isinstance(data, dict) else None
                target = url.rsplit("/", 1)[1]
                if name == "groups" or any(m.get("name") == "groups" and m.get("id") == target for m in self.mappers.values()):
                    out.append((method, url, data))
        return out


def _run(monkeypatch, kc: FakeKeycloak) -> None:
    mod = _load()
    monkeypatch.setattr(mod, "_req", kc.req)
    monkeypatch.setattr(mod, "master_token", lambda base, user, password: "fixture-admin-token")
    for key in ("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "LDAP_TEST_PASSWORD", "KEYCLOAK_TEST_USER_PASSWORD",
                "ADMIN_UI_ORIGIN", "SWG_ADMIN_FQDN", "SWG_MGMT_IP"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("KEYCLOAK_URL", BASE)
    monkeypatch.setenv("KEYCLOAK_ADMIN_PASSWORD", "fixture-master-password")
    monkeypatch.setattr(sys, "argv", ["keycloak_configure_ai_swg.py"])
    mod.main()


def _assert_groups_mapper(mapper: dict) -> None:
    assert mapper["protocol"] == "openid-connect"
    assert mapper["protocolMapper"] == "oidc-group-membership-mapper"
    for key, value in WANT_CONFIG.items():
        assert mapper["config"].get(key) == value, (key, mapper["config"])


AUDIENCE = {"id": "m-aud", "name": "audience-admin-ui", "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper", "config": {"included.client.audience": "admin-ui"}}


@pytest.mark.parametrize("client_exists", [False, True], ids=["new-install", "upgrade"])
def test_init_gives_admin_ui_a_groups_claim(monkeypatch, client_exists):
    kc = FakeKeycloak(client_exists=client_exists, mappers=[AUDIENCE] if client_exists else [])
    _run(monkeypatch, kc)
    found = kc.groups_mappers()
    assert len(found) == 1, f"admin-ui needs exactly one 'groups' mapper; mappers now {list(kc.mappers.values())}"
    _assert_groups_mapper(found[0])


def test_init_is_idempotent_when_the_mapper_is_right(monkeypatch):
    kc = FakeKeycloak(client_exists=True, mappers=[AUDIENCE])
    _run(monkeypatch, kc)
    first = kc.groups_mappers()
    assert len(first) == 1, "the first run creates the mapper"
    kc.calls.clear()
    _run(monkeypatch, kc)
    assert kc.groups_mappers() == first, "a second run must keep the same mapper"
    assert kc.writes_to_groups() == [], "a second run must not write the mapper again"


@pytest.mark.parametrize(
    "drift",
    [{"full.path": "true"}, {"claim.name": "memberOf"}, {"access.token.claim": "false"}],
    ids=["full-path", "other-claim", "not-in-access-token"],
)
def test_init_corrects_a_drifted_groups_mapper_in_place(monkeypatch, drift):
    stale = {"id": "m-groups", "name": "groups", "protocol": "openid-connect",
             "protocolMapper": "oidc-group-membership-mapper", "config": {**WANT_CONFIG, **drift}}
    kc = FakeKeycloak(client_exists=True, mappers=[AUDIENCE, stale])
    _run(monkeypatch, kc)
    found = kc.groups_mappers()
    assert [m["id"] for m in found] == ["m-groups"], "corrected in place (same id), not duplicated"
    _assert_groups_mapper(found[0])


def test_init_replaces_a_groups_mapper_of_another_type(monkeypatch):
    """A mapper named 'groups' of another kind (e.g. realm roles) would put role names where the console
    role map reads group names."""
    other = {"id": "m-roles", "name": "groups", "protocol": "openid-connect",
             "protocolMapper": "oidc-usermodel-realm-role-mapper",
             "config": {"claim.name": "groups", "multivalued": "true", "access.token.claim": "true"}}
    kc = FakeKeycloak(client_exists=True, mappers=[AUDIENCE, other])
    _run(monkeypatch, kc)
    found = kc.groups_mappers()
    assert len(found) == 1 and found[0]["id"] != "m-roles"
    _assert_groups_mapper(found[0])


def test_init_stops_when_keycloak_refuses_the_mapper(monkeypatch):
    kc = FakeKeycloak(client_exists=True, mappers=[AUDIENCE], refuse_groups=True)
    with pytest.raises(SystemExit) as exc:
        _run(monkeypatch, kc)
    assert "groups" in str(exc.value).lower()
