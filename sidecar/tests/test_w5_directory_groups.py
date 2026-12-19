"""F4 (W5 lab sitting): Active Directory groups must reach Keycloak so the console role map can use them.

Before this fix the Directory save created only the LDAP user federation: no group-ldap-mapper, so a
directory user's token carried no AD group and a console role mapping for an AD group could never apply.
It also asked Keycloak for the admin-ui client with the directory client, which cannot see clients
(Keycloak 25.0.6 answers that lookup with 200 [] on lab1), and reported the result as a mapper check.
Fake shapes follow GET /components and sub-component metadata captured on lab1 (Keycloak 25.0.6).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_keycloak_ldap as ldap_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

PROVIDER_TYPE = "org.keycloak.storage.UserStorageProvider"
MAPPER_TYPE = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper"
USERS_DN = "CN=Users,DC=corp,DC=example"
DOMAIN_ROOT = "DC=corp,DC=example"

SAVE = {
    "connection_url": "ldaps://dc01.corp.example:636",
    "bind_dn": "CN=svc-sso,CN=Users,DC=corp,DC=example",
    "bind_password": "fixture-bind-password",
    "users_dn": USERS_DN,
    "user_object_class": "user",
    "username_ldap_attribute": "sAMAccountName",
    "use_start_tls": False,
}


class _KC:
    """Stateful fake of the realm admin API the Directory save uses (directory client token)."""

    def __init__(self) -> None:
        self.components: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str, Any]] = []
        self.refuse_mapper = False
        self._n = 0

    def provider(self, cid: str = "ldap-1") -> None:
        self.components[cid] = {
            "id": cid,
            "name": "swg-ldap",
            "providerId": "ldap",
            "providerType": PROVIDER_TYPE,
            "parentId": "realm-uuid",
            "config": {"usersDn": [USERS_DN], "bindCredential": ["**********"], "editMode": ["READ_ONLY"],
                       "connectionUrl": [SAVE["connection_url"]], "bindDn": [SAVE["bind_dn"]]},
        }
        # Keycloak creates these on provider create (seen on lab1); none of them is a group mapper.
        for name, attr in (("username", "sAMAccountName"), ("email", "mail")):
            self._n += 1
            mid = f"um-{self._n}"
            self.components[mid] = {"id": mid, "name": name, "providerId": "user-attribute-ldap-mapper",
                                    "providerType": MAPPER_TYPE, "parentId": cid,
                                    "config": {"ldap.attribute": [attr]}}

    def mapper(self, mid: str, name: str, groups_dn: str, parent: str = "ldap-1") -> None:
        self.components[mid] = {"id": mid, "name": name, "providerId": "group-ldap-mapper",
                                "providerType": MAPPER_TYPE, "parentId": parent,
                                "config": {"groups.dn": [groups_dn], "mode": ["READ_ONLY"]}}

    def group_mappers(self) -> list[dict[str, Any]]:
        return [c for c in self.components.values() if c.get("providerId") == "group-ldap-mapper"]

    def writes(self, method: str) -> list[tuple[str, str, Any]]:
        return [c for c in self.calls if c[0] == method and "/components" in c[1]]


KC = _KC()


class _Directory:
    """Fake of the base-scope read the save makes in AD before it writes a custom groups search base.

    Live on lab1 (Keycloak 25.0.6): with a group mapper whose groups DN does not exist, the token endpoint
    answered 500 to a real Kerberos sign-in, so every directory sign-in failed until the DN was corrected."""

    def __init__(self) -> None:
        self.existing = {"ou=groups,dc=corp,dc=example", "dc=corp,dc=example"}
        self.outcome: str | None = None  # force an outcome, e.g. "ldap_connection_failed"
        self.calls: list[dict[str, Any]] = []

    def lookup(self, **kw: Any) -> str:
        self.calls.append(kw)
        if self.outcome:
            return self.outcome
        key = ",".join(p.strip().lower() for p in kw["groups_dn"].split(","))
        return "found" if key in self.existing else "not_found"


DIR = _Directory()


class _FakeAsyncClient:
    def __init__(self, *_a, **_k) -> None:
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return None

    async def aclose(self) -> None:
        return None

    async def post(self, url, **kwargs):
        u = str(url)
        body = kwargs.get("json")
        KC.calls.append(("POST", u, body if body is not None else kwargs.get("data")))
        if u.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "t-directory"})
        if u.endswith("/admin/realms/ai-swg/components"):
            if body.get("providerType") == MAPPER_TYPE and KC.refuse_mapper:
                return httpx.Response(400, json={"errorMessage": "refused by the fixture"})
            KC._n += 1
            cid = f"new-{KC._n}"
            KC.components[cid] = {"id": cid, **body}
            if body.get("providerType") == PROVIDER_TYPE:
                KC.provider(cid)  # Keycloak adds its default user-attribute mappers
                KC.components[cid].update({k: v for k, v in body.items() if k != "id"})
            return httpx.Response(201, headers={"Location": f"{u}/{cid}"})
        return httpx.Response(404, json={"error": f"unexpected POST {u}"})

    async def put(self, url, **kwargs):
        u = str(url)
        body = kwargs.get("json")
        KC.calls.append(("PUT", u, body))
        if "/components/" in u:
            cid = u.rsplit("/", 1)[1]
            if cid not in KC.components:
                return httpx.Response(404, json={"error": "Could not find component"})
            if body.get("providerType") == MAPPER_TYPE and KC.refuse_mapper:
                return httpx.Response(400, json={"errorMessage": "refused by the fixture"})
            KC.components[cid] = {**body, "id": cid}
            return httpx.Response(204)
        return httpx.Response(404, json={"error": f"unexpected PUT {u}"})

    async def get(self, url, **kwargs):
        u = str(url)
        params = kwargs.get("params") or {}
        KC.calls.append(("GET", u, params))
        if u.endswith("/admin/realms/ai-swg"):
            return httpx.Response(200, json={"id": "realm-uuid", "realm": "ai-swg"})
        if u.endswith("/admin/realms/ai-swg/components"):
            out = list(KC.components.values())
            if params.get("type"):
                out = [c for c in out if c.get("providerType") == params["type"]]
            if params.get("parent"):
                out = [c for c in out if c.get("parentId") == params["parent"]]
            return httpx.Response(200, json=out)
        if u.endswith("/admin/realms/ai-swg/clients"):
            # Keycloak 25.0.6 answer to the directory client (no view-clients), captured on lab1.
            return httpx.Response(200, json=[])
        return httpx.Response(404, json={"error": f"unexpected GET {u}"})

    async def request(self, method, url, **kwargs):
        KC.calls.append((method.upper(), str(url), kwargs.get("json")))
        return httpx.Response(404, json={})


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    global KC, DIR
    KC = _KC()
    DIR = _Directory()
    monkeypatch.setattr(ldap_mod, "_groups_dn_lookup_sync", lambda **kw: DIR.lookup(**kw))
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    _meta, audit = _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", "ai-swg")
    monkeypatch.setattr(config_mod, "KEYCLOAK_LDAP_COMPONENT_NAME", "swg-ldap")
    monkeypatch.setattr(config_mod, "LDAP_DIRECTORY_BIND_PASSWORD", "")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "kc-directory-not-a-real-secret")
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        monkeypatch.setattr(httpx, "AsyncClient", _FakeAsyncClient)
        yield client, {"Authorization": f"Bearer {tok}"}, audit


def _save(client, headers, **over):
    return client.post("/admin/identity/ldap", headers=headers, json={**SAVE, **over})


def _assert_ad_group_mapper(m: dict[str, Any], *, parent: str, groups_dn: str) -> None:
    assert m["providerId"] == "group-ldap-mapper"
    assert m["providerType"] == MAPPER_TYPE
    assert m["parentId"] == parent
    cfg = m["config"]
    assert cfg["groups.dn"] == [groups_dn]
    assert cfg["group.object.classes"] == ["group"]
    assert cfg["membership.ldap.attribute"] == ["member"]
    assert cfg["membership.attribute.type"] == ["DN"]
    assert cfg["group.name.ldap.attribute"] == ["cn"]
    # Read only: Keycloak never writes group membership back to AD.
    assert cfg["mode"] == ["READ_ONLY"]
    # Keycloak 25 default is true: an unknown group then triggers a sync of every group under the DN
    # (GroupLDAPStorageMapper.findKcGroupOrSyncFromLDAP); false creates only the user's own groups.
    assert cfg["preserve.group.inheritance"] == ["false"]
    assert cfg["user.roles.retrieve.strategy"] == ["LOAD_GROUPS_BY_MEMBER_ATTRIBUTE"]
    assert cfg["groups.path"] == ["/"]


def test_save_adds_a_read_only_ad_group_mapper_under_the_provider(box):
    client, headers, _audit = box
    KC.provider("ldap-1")
    r = _save(client, headers, groups_dn="OU=Groups,DC=corp,DC=example")
    assert r.status_code == 200, r.text[:500]
    found = KC.group_mappers()
    assert len(found) == 1, f"one AD group mapper expected, components {list(KC.components.values())}"
    _assert_ad_group_mapper(found[0], parent="ldap-1", groups_dn="OU=Groups,DC=corp,DC=example")
    out = r.json()["groups_mapper"]
    assert out["status"] == "created"
    assert out["groups_dn"] == "OU=Groups,DC=corp,DC=example"


@pytest.mark.parametrize("given", [None, "", "   "], ids=["absent", "empty", "blank"])
def test_blank_groups_dn_searches_the_whole_domain(box, given):
    """Default: the domain root of the users DN (AD keeps built-in groups in CN=Users and custom ones in OUs;
    the provider's search scope is subtree when unset, LDAPConfig.getSearchScope in Keycloak 25)."""
    client, headers, _audit = box
    KC.provider("ldap-1")
    body = {} if given is None else {"groups_dn": given}
    r = _save(client, headers, **body)
    assert r.status_code == 200, r.text[:500]
    (found,) = KC.group_mappers()
    _assert_ad_group_mapper(found, parent="ldap-1", groups_dn=DOMAIN_ROOT)


def test_a_new_provider_gets_the_mapper_too(box):
    client, headers, _audit = box
    r = _save(client, headers)
    assert r.status_code == 200, r.text[:500]
    providers = [c for c in KC.components.values() if c.get("providerType") == PROVIDER_TYPE]
    assert len(providers) == 1
    (found,) = KC.group_mappers()
    _assert_ad_group_mapper(found, parent=providers[0]["id"], groups_dn=DOMAIN_ROOT)


def test_saving_again_updates_the_same_mapper(box):
    client, headers, _audit = box
    KC.provider("ldap-1")
    assert _save(client, headers).status_code == 200
    (first,) = KC.group_mappers()
    KC.calls.clear()
    r = _save(client, headers, groups_dn="OU=Groups,DC=corp,DC=example")
    assert r.status_code == 200, r.text[:500]
    (now,) = KC.group_mappers()
    assert now["id"] == first["id"], "updated in place, not a second mapper"
    _assert_ad_group_mapper(now, parent="ldap-1", groups_dn="OU=Groups,DC=corp,DC=example")
    assert r.json()["groups_mapper"]["status"] == "updated"
    assert not [c for c in KC.writes("POST") if (c[2] or {}).get("providerType") == MAPPER_TYPE]


def test_saving_the_same_settings_writes_no_mapper(box):
    client, headers, _audit = box
    KC.provider("ldap-1")
    assert _save(client, headers).status_code == 200
    KC.calls.clear()
    r = _save(client, headers)
    assert r.status_code == 200, r.text[:500]
    assert r.json()["groups_mapper"]["status"] == "unchanged"
    mapper_writes = [c for c in KC.writes("POST") + KC.writes("PUT") if (c[2] or {}).get("providerType") == MAPPER_TYPE]
    assert mapper_writes == []


def test_an_operator_group_mapper_is_left_alone(box):
    """Someone configured groups in Keycloak directly: keep theirs, add no second group mapper."""
    client, headers, _audit = box
    KC.provider("ldap-1")
    KC.mapper("op-1", "corp groups", "OU=Teams,DC=corp,DC=example")
    r = _save(client, headers)
    assert r.status_code == 200, r.text[:500]
    found = KC.group_mappers()
    assert [m["id"] for m in found] == ["op-1"]
    assert found[0]["config"]["groups.dn"] == ["OU=Teams,DC=corp,DC=example"]
    out = r.json()["groups_mapper"]
    assert out["status"] == "kept_existing" and out["name"] == "corp groups"
    # Not ours: neither checked in the directory nor changed, and the answer says so.
    assert out["checked"] is False
    assert "not check" in out["detail"]
    assert DIR.calls == []


def test_keycloak_refusing_the_group_mapper_fails_the_save(box):
    client, headers, audit = box
    KC.provider("ldap-1")
    KC.refuse_mapper = True
    r = _save(client, headers)
    assert r.status_code == 502, r.text[:500]
    assert "group" in r.json()["detail"].lower()
    # The provider was saved before the mapper was refused: the answer and the audit entry both say so.
    assert "saved" in r.json()["detail"].lower()
    assert [c for c in KC.writes("PUT") if c[1].endswith("/components/ldap-1")], "provider written"
    (row,) = [a for a in audit.rows if a.get("action") == "ldap_federation_save"]
    assert row["details"]["groups_mapper"]["status"] == "failed"


def test_the_admin_ui_groups_claim_is_reported_unverified_not_ok(box):
    """The directory client cannot read the admin-ui client (keycloak-init owns its mapper): the save must
    not look it up, and must not report it as checked."""
    client, headers, audit = box
    KC.provider("ldap-1")
    r = _save(client, headers)
    assert r.status_code == 200, r.text[:500]
    claim = r.json()["groups_claim_mapper"]
    assert claim["ok"] is False
    assert claim["verified"] is False
    assert claim["claim"] == "groups"
    assert not [c for c in KC.calls if "/clients" in c[1]], "the directory client cannot see clients"


@pytest.mark.parametrize("bad", ["not a dn", "OU=Groups,DC=corp\nDC=example", "OU=Groups\x00,DC=corp"])
def test_groups_dn_must_be_a_single_line_dn(box, bad):
    client, headers, _audit = box
    KC.provider("ldap-1")
    r = _save(client, headers, groups_dn=bad)
    assert r.status_code == 422, r.text[:300]
    assert KC.group_mappers() == []


def test_get_shows_the_groups_dn_and_whether_groups_are_imported(box):
    client, headers, _audit = box
    KC.provider("ldap-1")
    r = client.get("/admin/identity/ldap", headers=headers)
    assert r.status_code == 200, r.text[:500]
    assert r.json()["groups_mapper"] == "missing"
    assert r.json()["groups_dn"] == ""
    assert _save(client, headers, groups_dn="OU=Groups,DC=corp,DC=example").status_code == 200
    r = client.get("/admin/identity/ldap", headers=headers)
    assert r.json()["groups_mapper"] == "present"
    assert r.json()["groups_dn"] == "OU=Groups,DC=corp,DC=example"


def _component_writes() -> list[tuple[str, str, Any]]:
    return KC.writes("POST") + KC.writes("PUT")


def test_a_groups_dn_missing_from_the_directory_is_refused_before_anything_is_written(box):
    client, headers, _audit = box
    KC.provider("ldap-1")
    r = _save(client, headers, groups_dn="OU=NoSuchOU,DC=corp,DC=example")
    assert r.status_code == 422, r.text[:500]
    detail = r.json()["detail"]
    assert "OU=NoSuchOU,DC=corp,DC=example" in detail and "not found" in detail.lower()
    assert _component_writes() == [], "neither the provider nor a mapper may be written"
    assert KC.group_mappers() == []
    # Checked with the settings being saved: the same server, account and TLS choice Keycloak will use.
    (call,) = DIR.calls
    assert call == {
        "connection_url": SAVE["connection_url"],
        "bind_dn": SAVE["bind_dn"],
        "bind_password": SAVE["bind_password"],
        "use_start_tls": False,
        "groups_dn": "OU=NoSuchOU,DC=corp,DC=example",
    }


def test_a_custom_groups_dn_found_in_the_directory_is_saved(box):
    client, headers, _audit = box
    KC.provider("ldap-1")
    r = _save(client, headers, groups_dn="OU=Groups,DC=corp,DC=example")
    assert r.status_code == 200, r.text[:500]
    assert [c["groups_dn"] for c in DIR.calls] == ["OU=Groups,DC=corp,DC=example"]
    (found,) = KC.group_mappers()
    _assert_ad_group_mapper(found, parent="ldap-1", groups_dn="OU=Groups,DC=corp,DC=example")


@pytest.mark.parametrize("outcome", ["ldap_connection_failed", "bind_failed", "search_failed", "ldap3_missing"])
def test_a_custom_groups_dn_that_cannot_be_checked_is_not_saved(box, outcome):
    client, headers, _audit = box
    KC.provider("ldap-1")
    DIR.outcome = outcome
    r = _save(client, headers, groups_dn="OU=Groups,DC=corp,DC=example")
    assert r.status_code == 502, r.text[:500]
    assert "groups search base" in r.json()["detail"].lower()
    assert _component_writes() == []
    assert KC.group_mappers() == []


@pytest.mark.parametrize("given", [None, "", "dc=corp, dc=example", "DC=corp,DC=example"],
                         ids=["absent", "empty", "default-other-case", "default"])
def test_the_domain_root_default_needs_no_directory_read(box, given):
    """The default is the domain root above the users DN: it exists whenever the users DN does."""
    client, headers, _audit = box
    KC.provider("ldap-1")
    DIR.outcome = "ldap_connection_failed"  # would refuse the save if it were read
    body = {} if given is None else {"groups_dn": given}
    r = _save(client, headers, **body)
    assert r.status_code == 200, r.text[:500]
    assert DIR.calls == []
    # Control: a custom base on the same box is read (so the empty list above is not vacuous).
    DIR.outcome = None
    assert _save(client, headers, groups_dn="OU=Groups,DC=corp,DC=example").status_code == 200
    assert [c["groups_dn"] for c in DIR.calls] == ["OU=Groups,DC=corp,DC=example"]


def test_a_blank_bind_password_checks_with_the_cached_one(box):
    """The form leaves the password blank to keep it; the check then uses the password cached at the last
    test or save (Keycloak only returns it masked)."""
    client, headers, _audit = box
    KC.provider("ldap-1")
    database_mod.redis_client.kv[ldap_mod._ldap_bind_redis_key()] = "cached-bind-password"
    r = _save(client, headers, bind_password="", groups_dn="OU=Groups,DC=corp,DC=example")
    assert r.status_code == 200, r.text[:500]
    assert [c["bind_password"] for c in DIR.calls] == ["cached-bind-password"]


def test_no_bind_password_at_all_refuses_a_custom_groups_dn(box):
    client, headers, _audit = box
    KC.provider("ldap-1")
    r = _save(client, headers, bind_password="", groups_dn="OU=Groups,DC=corp,DC=example")
    assert r.status_code == 422, r.text[:500]
    assert "bind password" in r.json()["detail"].lower()
    assert DIR.calls == []
    assert _component_writes() == []


class _FakeLdap3:
    """Just enough of ldap3 for _groups_dn_lookup_sync: records the search, answers with a set result."""

    NONE, SIMPLE, BASE, SUBTREE = "NONE", "SIMPLE", "BASE", "SUBTREE"

    def __init__(self, *, bind_ok: bool = True, result: int = 0, entries: int = 1, raise_on_open: bool = False):
        self.bind_ok, self.result, self.entries, self.raise_on_open = bind_ok, result, entries, raise_on_open
        self.seen: dict[str, Any] = {}
        fake = self

        class Server:
            def __init__(self, url, **kw):
                fake.seen["url"] = url

        class Connection:
            def __init__(self, server, **kw):
                fake.seen["connection"] = kw
                self.result: dict[str, Any] = {}
                self.response: list[dict[str, Any]] = []
                self.last_error = ""

            def open(self):
                if fake.raise_on_open:
                    raise OSError("connection refused")

            def start_tls(self, **_kw):
                fake.seen["start_tls"] = True
                self.socket = type("TlsSocket", (), {"version": staticmethod(lambda: "TLSv1.3")})()
                return True

            def bind(self):
                return fake.bind_ok

            def search(self, **kw):
                fake.seen["search"] = kw
                self.result = {"result": fake.result, "description": {0: "success", 32: "noSuchObject", 10: "referral"}.get(fake.result, "other")}
                self.response = [{"type": "searchResEntry", "dn": kw["search_base"]}] * fake.entries
                return fake.result == 0 and fake.entries > 0

            def unbind(self):
                fake.seen["unbound"] = True

        class Tls:
            def __init__(self, **kw):
                fake.seen["tls"] = kw

        self.Tls, self.Server, self.Connection = Tls, Server, Connection


def _lookup(monkeypatch, fake: _FakeLdap3 | None, **over: Any) -> str:
    import sys

    monkeypatch.setitem(sys.modules, "ldap3", fake)
    kw = {"connection_url": "ldap://dc01.corp.example:389", "bind_dn": SAVE["bind_dn"], "bind_password": "pw",
          "use_start_tls": True, "groups_dn": "OU=Groups,DC=corp,DC=example", **over}
    return ldap_mod._groups_dn_lookup_sync(**kw)


@pytest.mark.parametrize(
    ("fake_kw", "want"),
    [
        ({}, "found"),
        ({"result": 32, "entries": 0}, "not_found"),  # noSuchObject
        ({"result": 10, "entries": 0}, "not_found"),  # referral: the DN is not in this directory
        ({"result": 0, "entries": 0}, "not_found"),  # hidden from the bind account: Keycloak cannot read it either
        ({"result": 50, "entries": 0}, "search_failed"),  # insufficientAccessRights and other refusals
        ({"bind_ok": False}, "bind_failed"),
        ({"raise_on_open": True}, "ldap_connection_failed"),
    ],
)
def test_the_directory_read_is_one_base_scope_lookup(monkeypatch, fake_kw, want):
    fake = _FakeLdap3(**fake_kw)
    assert _lookup(monkeypatch, fake) == want
    if "search" in fake.seen:
        s = fake.seen["search"]
        assert s["search_base"] == "OU=Groups,DC=corp,DC=example"
        assert s["search_scope"] == "BASE"
        assert s["attributes"] == ["1.1"]  # no attribute values read
    # A referral is an answer, not a server to chase with the bind password.
    assert fake.seen["connection"]["auto_referrals"] is False
    assert fake.seen["connection"]["user"] == SAVE["bind_dn"]
    assert fake.seen.get("start_tls") is (None if fake_kw.get("raise_on_open") else True)
    assert fake.seen.get("unbound") is True


def test_the_directory_read_without_ldap3_says_so(monkeypatch):
    assert _lookup(monkeypatch, None) == "ldap3_missing"


@pytest.mark.parametrize("source", ["redis", "env"])
@pytest.mark.parametrize(
    "other",
    [{"connection_url": "ldaps://elsewhere.example:636"}, {"bind_dn": "CN=someone,CN=Users,DC=corp,DC=example"}],
    ids=["other-server", "other-account"],
)
def test_the_stored_bind_password_never_goes_to_another_server_or_account(box, monkeypatch, source, other):
    """Grok w5-groups-review P2: with the password field blank, the check may only use the stored password
    with the server and account it was saved for; anything else needs the password typed in this request."""
    client, headers, _audit = box
    KC.provider("ldap-1")
    if source == "redis":
        database_mod.redis_client.kv[ldap_mod._ldap_bind_redis_key()] = "cached-bind-password"
    else:
        monkeypatch.setattr(config_mod, "LDAP_DIRECTORY_BIND_PASSWORD", "env-bind-password")
    r = _save(client, headers, bind_password="", groups_dn="OU=Groups,DC=corp,DC=example", **other)
    assert r.status_code == 422, r.text[:500]
    assert "bind password" in r.json()["detail"].lower()
    assert DIR.calls == [], "no bind with the stored password"
    assert _component_writes() == []


def test_a_new_directory_needs_the_password_typed_for_a_custom_groups_dn(box, monkeypatch):
    client, headers, _audit = box
    monkeypatch.setattr(config_mod, "LDAP_DIRECTORY_BIND_PASSWORD", "env-bind-password")
    r = _save(client, headers, bind_password="", groups_dn="OU=Groups,DC=corp,DC=example")
    assert r.status_code == 422, r.text[:500]
    assert DIR.calls == []
    assert _component_writes() == []


def test_the_same_server_and_account_in_another_spelling_may_use_the_stored_password(box):
    client, headers, _audit = box
    KC.provider("ldap-1")
    database_mod.redis_client.kv[ldap_mod._ldap_bind_redis_key()] = "cached-bind-password"
    r = _save(client, headers, bind_password="", groups_dn="OU=Groups,DC=corp,DC=example",
              connection_url=SAVE["connection_url"].upper() + " ", bind_dn=SAVE["bind_dn"].replace(",", ", ").lower())
    assert r.status_code == 200, r.text[:500]
    assert [c["bind_password"] for c in DIR.calls] == ["cached-bind-password"]


def _provider_puts() -> list[dict[str, Any]]:
    return [c[2] for c in KC.calls if c[0] == "PUT" and c[1].endswith("/components/ldap-1")]


def test_the_save_bounds_how_long_keycloak_keeps_a_users_groups(box):
    """Live on lab1: the provider had no cache policy, so Keycloak kept a user's groups with no expiry. A user
    added to an AD group got no `groups` claim until the user cache was cleared; a user removed from a group mapped
    to a console role would keep that role until Keycloak restarts. Keycloak 25.0.6 keys (CacheableStorageProviderModel):
    cachePolicy=MAX_LIFESPAN, maxLifespan in milliseconds, checked on every cache hit (shouldInvalidate)."""
    client, headers, audit = box
    KC.provider("ldap-1")
    r = _save(client, headers)
    assert r.status_code == 200, r.text[:500]
    (put,) = _provider_puts()
    assert put["config"]["cachePolicy"] == ["MAX_LIFESPAN"]
    assert put["config"]["maxLifespan"] == ["300000"]
    assert r.json()["directory_cache"] == {"policy": "MAX_LIFESPAN", "max_lifespan_ms": 300000, "status": "set"}
    (row,) = [a for a in audit.rows if a.get("action") == "ldap_federation_save"]
    assert row["details"]["directory_cache"] == r.json()["directory_cache"]


def test_a_new_provider_gets_the_bounded_cache_too(box):
    client, headers, _audit = box
    r = _save(client, headers)
    assert r.status_code == 200, r.text[:500]
    (post,) = [c[2] for c in KC.writes("POST") if (c[2] or {}).get("providerType") == PROVIDER_TYPE]
    assert post["config"]["cachePolicy"] == ["MAX_LIFESPAN"]
    assert post["config"]["maxLifespan"] == ["300000"]


@pytest.mark.parametrize(
    "operator",
    [
        {"cachePolicy": ["NO_CACHE"]},
        {"cachePolicy": ["MAX_LIFESPAN"], "maxLifespan": ["60000"]},
        # Keycloak 25.0.6: lifespan unset (-1) or <= 0 makes shouldInvalidate true on every read (grok review3 P2).
        {"cachePolicy": ["MAX_LIFESPAN"]},
        {"cachePolicy": ["MAX_LIFESPAN"], "maxLifespan": ["0"]},
        {"cachePolicy": ["MAX_LIFESPAN"], "maxLifespan": ["-1"]},
    ],
    ids=["no-cache", "one-minute", "lifespan-unset", "lifespan-zero", "lifespan-negative"],
)
def test_a_stricter_cache_set_by_the_operator_is_kept(box, operator):
    client, headers, _audit = box
    KC.provider("ldap-1")
    KC.components["ldap-1"]["config"].update(operator)
    r = _save(client, headers)
    assert r.status_code == 200, r.text[:500]
    (put,) = _provider_puts()
    # Sent back exactly as set (works whether Keycloak merges or replaces the config on update).
    for key, value in operator.items():
        assert put["config"][key] == value, "never loosened"
    if "maxLifespan" not in operator:
        assert "maxLifespan" not in put["config"], "no lifespan added to a policy that has none"
    assert r.json()["directory_cache"]["status"] == "kept_stricter"


@pytest.mark.parametrize(
    "operator",
    [{"cachePolicy": ["DEFAULT"]}, {"cachePolicy": ["EVICT_WEEKLY"], "evictionDay": ["1"]},
     {"cachePolicy": ["MAX_LIFESPAN"], "maxLifespan": ["86400000"]},
     # Not a number: Keycloak cannot parse it (Long.valueOf), so the save repairs it.
     {"cachePolicy": ["MAX_LIFESPAN"], "maxLifespan": ["five minutes"]}],
    ids=["default", "weekly", "one-day", "lifespan-not-a-number"],
)
def test_a_looser_cache_is_bounded(box, operator):
    client, headers, _audit = box
    KC.provider("ldap-1")
    KC.components["ldap-1"]["config"].update(operator)
    r = _save(client, headers)
    assert r.status_code == 200, r.text[:500]
    (put,) = _provider_puts()
    assert put["config"]["cachePolicy"] == ["MAX_LIFESPAN"]
    assert put["config"]["maxLifespan"] == ["300000"]
    assert r.json()["directory_cache"]["status"] == "set"


def test_saving_again_reports_our_own_cache_as_set_not_as_an_operator_choice(box):
    client, headers, _audit = box
    KC.provider("ldap-1")
    assert _save(client, headers).status_code == 200
    KC.components["ldap-1"]["config"].update({"cachePolicy": ["MAX_LIFESPAN"], "maxLifespan": ["300000"]})
    r = _save(client, headers)
    assert r.status_code == 200, r.text[:500]
    assert r.json()["directory_cache"] == {"policy": "MAX_LIFESPAN", "max_lifespan_ms": 300000, "status": "set"}
