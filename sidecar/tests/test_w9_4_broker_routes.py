"""W9-4: the identity-provider (broker) settings routes, round 2 (path (a), CTO Q1 FINAL + Q8, and
ruling W9-4 R2 on egress).

Failing first on 1b04b56e: ``sidecar/app/admin_keycloak_broker.py`` does not exist yet.
Design: docs/design/w9-4-idp-broker.md §3.4 (apply and Test path), §4 (routes, secret custody),
§5 (outages), §7 (egress), threat model T12-T19, T23, T25.

Path (a): the sidecar stores the requested provider in MongoDB (collection ``identity_broker``,
``_id`` = tenant, in the backup set) and asks the host agent to apply it
(``POST /v1/priv/keycloak-broker-apply`` → ``amastan-priv`` → keycloak-init as realm admin). The
sidecar never calls Keycloak's identity-provider API. The admin sees requested / tested / applied /
failed.

Ruling W9-4 R2: the sidecar never fetches the provider, and never resolves its names either. The
Test (discovery fetch, TLS check, address checks) runs in keycloak-init, which sits on the
management egress bridge, through ``POST /v1/priv/keycloak-broker-test``. Its result is written back
to Mongo. The address checks on names, redirects and rebinding are tested on keycloak-init's side
(tests/scripts/test_w9_4_broker_representation.py); this file keeps the save-time literal checks.

Seams the module uses (stated so the fakes below are the contract):
  * ``database.authenticated_collection("identity_broker")``
  * ``host_agent_client.host_agent_request(method, path, json, timeout=...)`` (module attribute)
  Any ``httpx.AsyncClient`` use or provider-name lookup from the sidecar is recorded and fails a test.
"""

from __future__ import annotations

import copy
import json
import logging
import socket
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import host_agent_client
from sidecar.app import main as app_main
from sidecar.app.data_plane_guard import data_plane_path_allowed
from sidecar.tests.conftest import RSA_PRIVATE_KEY_PATH
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

KC = "http://keycloak:8080"
REALM = "ai-swg"
OUR_ISSUER = "https://198.51.100.20:8443/realms/ai-swg"  # management console origin (TEST-NET-2)
UP_IP = "203.0.113.10"  # the customer's provider (TEST-NET-3)
UP_HOST = f"https://{UP_IP}"
UP = f"{UP_HOST}/realms/corp"
ALIAS = "corp"
SECRET = "w94-not-a-real-client-secret-7Qx2"
CLIENT_ID = "amastan-console"
COLLECTION = "identity_broker"
APPLY_PATH = "/v1/priv/keycloak-broker-apply"
TEST_PATH = "/v1/priv/keycloak-broker-test"

BROKER = "/admin/identity/broker"
PUBLIC_STATE = "/api/auth/broker-sign-in"
BODY = {
    "alias": ALIAS,
    "display_name": "Corp sign-in",
    "issuer": UP,
    "authorization_url": f"{UP}/protocol/openid-connect/auth",
    "token_url": f"{UP}/protocol/openid-connect/token",
    "jwks_url": f"{UP}/protocol/openid-connect/certs",
    "client_id": CLIENT_ID,
    "client_secret": SECRET,
}

ROUTES = [
    ("GET", BROKER),
    ("PUT", BROKER),
    ("POST", f"{BROKER}/test"),
    ("POST", f"{BROKER}/enable"),
    ("POST", f"{BROKER}/disable"),
    ("POST", f"{BROKER}/apply"),
    ("DELETE", BROKER),
]
MUTATIONS = [r for r in ROUTES if r[0] != "GET"]


# --- Fakes -----------------------------------------------------------------------------------


class FakeColl:
    """Motor-like collection keyed by ``_id``."""

    def __init__(self) -> None:
        self.docs: dict[str, dict] = {}

    async def find_one(self, query, *_a, **_k):
        doc = self.docs.get((query or {}).get("_id"))
        return copy.deepcopy(doc) if doc is not None else None

    async def replace_one(self, query, doc, upsert=False, **_k):
        key = query["_id"]
        matched = key in self.docs
        if matched or upsert:
            self.docs[key] = copy.deepcopy({**doc, "_id": key})
        return SimpleNamespace(matched_count=int(matched), modified_count=int(matched), upserted_id=None if matched else key)

    async def update_one(self, query, update, upsert=False, **_k):
        key = query["_id"]
        matched = key in self.docs
        if not matched and not upsert:
            return SimpleNamespace(matched_count=0, modified_count=0, upserted_id=None)
        doc = self.docs.setdefault(key, {"_id": key})
        for k, v in (update.get("$set") or {}).items():
            doc[k] = copy.deepcopy(v)
        for k in (update.get("$unset") or {}):
            doc.pop(k, None)
        for k, v in (update.get("$inc") or {}).items():
            doc[k] = doc.get(k, 0) + v
        return SimpleNamespace(matched_count=int(matched), modified_count=1, upserted_id=None if matched else key)

    async def delete_one(self, query, **_k):
        return SimpleNamespace(deleted_count=int(self.docs.pop(query["_id"], None) is not None))

    def dump(self) -> str:
        return json.dumps(self.docs, sort_keys=True, default=str)


class FakeHostAgent:
    """The host agent's broker routes (each runs keycloak-init through amastan-priv).

    ``mode`` (both routes): ok | keycloak_down | unreachable.
    ``test_mode`` (Test only): tested | issuer_mismatch | provider_down | stale_revision.
    """

    calls: list[tuple[str, str, dict]] = []
    mode = "ok"
    test_mode = "tested"

    @classmethod
    def reset(cls) -> None:
        cls.calls, cls.mode, cls.test_mode = [], "ok", "tested"

    @classmethod
    async def request(cls, method, path, json=None, *, timeout=None):  # noqa: A002 - mirrors the client
        cls.calls.append((str(method).upper(), str(path), copy.deepcopy(json or {})))
        if cls.mode == "unreachable":
            raise httpx.ConnectError("[Errno 2] No such file or directory: '/run/amastan-agent/agent.sock'")
        rev = (json or {}).get("revision")
        if path == APPLY_PATH:
            if cls.mode == "keycloak_down":
                return {"state": "failed", "revision": rev, "detail": "Keycloak is not answering"}
            return {"state": "applied", "revision": rev, "detail": ""}
        if path == TEST_PATH:
            if cls.test_mode == "issuer_mismatch":
                return {"state": "failed", "ok": False, "revision": rev, "detail": "issuer does not match"}
            if cls.test_mode == "provider_down":
                return {"state": "failed", "ok": False, "revision": rev, "detail": "could not reach the provider"}
            if cls.test_mode == "stale_revision":
                return {"state": "tested", "ok": True, "revision": (rev or 0) - 1, "detail": ""}
            return {"state": "tested", "ok": True, "revision": rev, "detail": ""}
        raise httpx.HTTPStatusError("404", request=httpx.Request(method, "http://agent" + path), response=httpx.Response(404))

    @classmethod
    def applies(cls) -> list[dict]:
        return [j for m, p, j in cls.calls if m == "POST" and p == APPLY_PATH]

    @classmethod
    def tests(cls) -> list[dict]:
        return [j for m, p, j in cls.calls if m == "POST" and p == TEST_PATH]


class FakeNet:
    """Stands in for ``httpx.AsyncClient``. The sidecar must make no outbound HTTP call in this item
    (ruling W9-4 R2): every call is recorded and refused, and the tests assert the list stays empty."""

    calls: list[tuple[str, str, dict]] = []
    inits: list[dict] = []

    @classmethod
    def reset(cls) -> None:
        cls.calls, cls.inits = [], []

    def __init__(self, *_a, **kwargs) -> None:
        FakeNet.inits.append(dict(kwargs))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return None

    async def aclose(self) -> None:
        return None

    async def get(self, url, **k):
        return await self.request("GET", url, **k)

    async def post(self, url, **k):
        return await self.request("POST", url, **k)

    async def put(self, url, **k):
        return await self.request("PUT", url, **k)

    async def delete(self, url, **k):
        return await self.request("DELETE", url, **k)

    async def send(self, request: httpx.Request, **k):
        return await self.request(request.method, str(request.url), **k)

    async def request(self, method, url, **k):
        FakeNet.calls.append((str(method).upper(), str(url), dict(k)))
        raise httpx.ConnectError(f"no outbound call expected from the sidecar: {url}", request=httpx.Request(method, url))


# Provider names used below. The sidecar must never look them up (the Test resolves in keycloak-init).
PROVIDER_NAMES = ("idp.corp.example", "meta.corp.example", "mixed.corp.example")
DNS_LOOKUPS: list[str] = []


def install_dns_trap(monkeypatch: pytest.MonkeyPatch) -> None:
    real = socket.getaddrinfo

    def trap(host, port, *a, **k):
        if isinstance(host, (bytes, bytearray)):
            host = host.decode()
        if host in PROVIDER_NAMES or host == UP_IP:
            DNS_LOOKUPS.append(str(host))
            raise socket.gaierror(socket.EAI_NONAME, "no lookup of the provider from the sidecar")
        return real(host, port, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", trap)


NAMED = {k: v.replace(UP_HOST, "https://idp.corp.example") if isinstance(v, str) else v for k, v in BODY.items()}


def configure_broker_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeColl:
    """SSO on, HTTPS console issuer, JWT key for HKDF, Mongo + host agent + provider fakes."""
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", KC)
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", REALM)
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", OUR_ISSUER)
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "kc-directory-not-a-real-secret")
    priv = tmp_path / "broker-private.pem"
    if not priv.exists():
        priv.write_text(RSA_PRIVATE_KEY_PATH.read_text())
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(priv))
    coll = FakeColl()
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: coll if name == COLLECTION else None)
    monkeypatch.setattr(host_agent_client, "host_agent_request", FakeHostAgent.request)
    FakeHostAgent.reset()
    FakeNet.reset()
    DNS_LOOKUPS.clear()
    install_dns_trap(monkeypatch)
    return coll


@pytest.fixture
def box(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    coll = configure_broker_env(monkeypatch, tmp_path)
    # Subjects seeded by conftest's console-account store (root, admin, alice), so the Bearer
    # account binding passes and the role check is what answers.
    subjects = {"superadmin": "root", "admin": "admin", "auditor": "alice"}
    tokens = {
        role: _mint_bearer(monkeypatch, tmp_path, roles=[role], sub=subjects[role])
        for role in ("superadmin", "admin", "auditor")
    }
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        monkeypatch.setattr(httpx, "AsyncClient", FakeNet)
        yield {
            "client": client,
            "coll": coll,
            **{role: {"Authorization": f"Bearer {tok}"} for role, tok in tokens.items()},
        }
    FakeNet.reset()
    FakeHostAgent.reset()


def _call(client: TestClient, headers: dict, method: str, path: str, body=None):
    if method == "PUT" and body is None:
        body = BODY
    if body is not None:
        return client.request(method, path, headers=headers, json=body)
    return client.request(method, path, headers=headers)


def _configured(box, *, tested: bool = True, enabled: bool = False) -> None:
    client, sa = box["client"], box["superadmin"]
    r = client.put(BROKER, headers=sa, json=BODY)
    assert r.status_code == 200, r.text[:400]
    if tested or enabled:
        t = client.post(f"{BROKER}/test", headers=sa)
        assert t.status_code == 200 and t.json()["ok"] is True, t.text[:400]
    if enabled:
        e = client.post(f"{BROKER}/enable", headers=sa)
        assert e.status_code == 200, e.text[:400]


def _capture_trail(monkeypatch) -> list[tuple[str, dict]]:
    rows: list[tuple[str, dict]] = []

    async def _append(*_a, **kwargs):
        rows.append((str(kwargs.get("action")), dict(kwargs.get("details") or {})))
        return {"seq": len(rows)}

    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _append)
    return rows


# --- Access ---


@pytest.mark.parametrize("role", ["admin", "auditor"])
@pytest.mark.parametrize("method,path", ROUTES, ids=[f"{m} {p}" for m, p in ROUTES])
def test_non_superadmin_is_403(box, role, method, path) -> None:
    r = _call(box["client"], box[role], method, path)
    assert r.status_code == 403, (role, method, path, r.status_code, r.text[:300])
    assert FakeHostAgent.calls == []


@pytest.mark.parametrize("method,path", MUTATIONS, ids=[f"{m} {p}" for m, p in MUTATIONS])
def test_sso_off_mutations_are_409_and_nothing_is_called(box, monkeypatch, method, path) -> None:
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    r = _call(box["client"], box["superadmin"], method, path)
    assert r.status_code == 409, (method, path, r.status_code, r.text[:300])
    assert "single sign-on is off" in r.json()["detail"].lower()
    assert FakeNet.calls == [] and FakeHostAgent.calls == []
    assert box["coll"].docs == {}


def test_sso_off_get_reports_state_without_any_call(box, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    r = box["client"].get(BROKER, headers=box["superadmin"])
    assert r.status_code == 200, r.text[:300]
    assert r.json()["sso_enabled"] is False
    assert FakeNet.calls == [] and FakeHostAgent.calls == []


def test_http_console_refuses_brokering(box, monkeypatch) -> None:
    """T23: in the HTTP console mode Keycloak's redirect would be http://...:8090."""
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "http://198.51.100.20:8090/realms/ai-swg")
    r = box["client"].put(BROKER, headers=box["superadmin"], json=BODY)
    assert r.status_code == 409, r.text[:300]
    assert "https" in r.json()["detail"].lower()
    assert FakeHostAgent.calls == [] and box["coll"].docs == {}


def test_settings_store_down_is_503_and_nothing_applied(box, monkeypatch) -> None:
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    client, sa = box["client"], box["superadmin"]
    assert client.get(BROKER, headers=sa).status_code == 503
    r = client.put(BROKER, headers=sa, json=BODY)
    assert r.status_code == 503, r.text[:300]
    assert FakeHostAgent.calls == []


# --- Requested / applied / failed (Q1 = path (a)) ---


def test_create_is_saved_disabled_and_applied_through_the_host_agent(box) -> None:
    client, sa = box["client"], box["superadmin"]
    put = client.put(BROKER, headers=sa, json=BODY)
    assert put.status_code == 200, put.text[:400]
    assert put.json()["saved"] is True
    assert put.json()["apply"]["state"] == "applied"
    applies = FakeHostAgent.applies()
    assert len(applies) == 1
    assert applies[0]["alias"] == ALIAS and applies[0]["enabled"] is False and applies[0]["present"] is True
    got = client.get(BROKER, headers=sa).json()
    assert got["enabled"] is False
    assert got["apply"]["state"] == "applied"
    assert got["apply"]["requested_revision"] == got["apply"]["applied_revision"] == applies[0]["revision"]
    assert got["apply"].get("at")


def test_sidecar_never_calls_keycloak_identity_provider_api(box) -> None:
    """Q1 FINAL: no manage/view-identity-providers in the sidecar; it makes no Keycloak IdP call."""
    _configured(box, tested=True, enabled=True)
    client, sa = box["client"], box["superadmin"]
    client.get(BROKER, headers=sa)
    client.post(f"{BROKER}/disable", headers=sa)
    client.delete(BROKER, headers=sa)
    assert not [u for _m, u, _k in FakeNet.calls if u.startswith(KC) or "/identity-provider/" in u]


def test_keycloak_down_change_is_saved_apply_failed_and_console_still_answers(box) -> None:
    client, sa = box["client"], box["superadmin"]
    FakeHostAgent.mode = "keycloak_down"
    put = client.put(BROKER, headers=sa, json=BODY)
    assert put.status_code == 200, put.text[:400]
    assert put.json()["saved"] is True and put.json()["apply"]["state"] == "failed"
    got = client.get(BROKER, headers=sa)
    assert got.status_code == 200, got.text[:300]
    apply = got.json()["apply"]
    assert apply["state"] == "failed"
    assert "keycloak" in apply["detail"].lower()
    assert apply["requested_revision"] > (apply.get("applied_revision") or 0)
    # Disable is the sidecar's intent first: it still answers with Keycloak down.
    assert client.post(f"{BROKER}/disable", headers=sa).status_code == 200
    # Apply again once Keycloak is back.
    FakeHostAgent.mode = "ok"
    again = client.post(f"{BROKER}/apply", headers=sa)
    assert again.status_code == 200, again.text[:300]
    after = client.get(BROKER, headers=sa).json()["apply"]
    assert after["state"] == "applied" and after["applied_revision"] == after["requested_revision"]


def test_host_agent_unreachable_change_saved_apply_failed_plainly(box) -> None:
    FakeHostAgent.mode = "unreachable"
    r = box["client"].put(BROKER, headers=box["superadmin"], json=BODY)
    assert r.status_code == 200, r.text[:300]
    apply = r.json()["apply"]
    assert apply["state"] == "failed"
    assert "agent" in apply["detail"].lower()
    assert "Errno" not in r.text and "Traceback" not in r.text and "agent.sock" not in r.text


def test_one_provider_in_v1(box) -> None:
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    r = client.put(BROKER, headers=sa, json=BODY | {"alias": "other"})
    assert r.status_code == 409, r.text[:300]


# --- Secret custody (T12) ---


def test_secret_never_returned(box) -> None:
    client, sa = box["client"], box["superadmin"]
    put = client.put(BROKER, headers=sa, json=BODY)
    assert put.status_code == 200, put.text[:400]
    assert SECRET not in put.text
    got = client.get(BROKER, headers=sa)
    assert SECRET not in got.text
    body = got.json()
    assert body["client_secret_set"] is True
    fp = body["client_secret_fingerprint"]
    assert fp and SECRET not in fp and len(fp) < len(SECRET)
    assert "client_secret" not in body


def test_secret_stored_encrypted_in_mongo(box) -> None:
    """Q8: the sidecar copy lives in MongoDB (``identity_broker``, in the backup set), encrypted."""
    assert box["client"].put(BROKER, headers=box["superadmin"], json=BODY).status_code == 200
    stored = box["coll"].dump()
    assert box["coll"].docs, "the requested provider must be kept in Mongo"
    assert SECRET not in stored
    assert "enc:" in stored


def test_secret_reaches_only_the_apply_call(box, monkeypatch, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    rows = _capture_trail(monkeypatch)
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    client.post(f"{BROKER}/test", headers=sa)
    FakeHostAgent.mode = "keycloak_down"
    client.post(f"{BROKER}/apply", headers=sa)
    applies = FakeHostAgent.applies()
    assert applies and all(SECRET in json.dumps(a) for a in applies)
    tests = FakeHostAgent.tests()
    assert tests and all(SECRET not in json.dumps(x) and "client_secret" not in json.dumps(x) for x in tests)
    assert SECRET not in caplog.text
    assert SECRET not in json.dumps(rows)
    assert not [u for _m, u, k in FakeNet.calls if SECRET in json.dumps(k, default=str) or SECRET in u]


def test_update_without_secret_keeps_it(box) -> None:
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    fp = client.get(BROKER, headers=sa).json()["client_secret_fingerprint"]
    without = {k: v for k, v in BODY.items() if k != "client_secret"} | {"display_name": "Corp"}
    r = client.put(BROKER, headers=sa, json=without)
    assert r.status_code == 200, r.text[:400]
    body = client.get(BROKER, headers=sa).json()
    assert body["client_secret_set"] is True and body["client_secret_fingerprint"] == fp
    assert SECRET in json.dumps(FakeHostAgent.applies()[-1])


# --- Audit (R2) ---


def test_every_change_and_every_apply_is_a_guarded_row(box, monkeypatch) -> None:
    rows = _capture_trail(monkeypatch)
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    assert client.post(f"{BROKER}/test", headers=sa).json()["ok"] is True
    assert client.post(f"{BROKER}/enable", headers=sa).status_code == 200
    assert client.put(BROKER, headers=sa, json=BODY | {"display_name": "Corp"}).status_code == 200
    assert client.post(f"{BROKER}/disable", headers=sa).status_code == 200
    assert client.delete(BROKER, headers=sa).status_code == 200

    broker_rows = [d for a, d in rows if a == "admin_keycloak_broker"]
    states = {(d.get("op"), d.get("state")) for d in broker_rows}
    for op in ("create", "update", "test", "enable", "disable", "delete", "apply"):
        assert (op, "started") in states and (op, "completed") in states, (op, states)
    assert sum(1 for d in broker_rows if d.get("op") == "apply" and d.get("state") == "started") == 5
    assert SECRET not in json.dumps(rows)
    assert any("client_secret_fingerprint" in d for d in broker_rows)


CHANGES = [
    ("PUT", BROKER, "none"),
    ("POST", f"{BROKER}/test", "saved"),
    ("POST", f"{BROKER}/enable", "tested"),
    ("POST", f"{BROKER}/disable", "enabled"),
    ("POST", f"{BROKER}/apply", "tested"),
    ("DELETE", BROKER, "tested"),
]


@pytest.mark.parametrize("method,path,before", CHANGES, ids=[f"{m} {p}" for m, p, _b in CHANGES])
def test_trail_down_changes_nothing(box, monkeypatch, method, path, before) -> None:
    if before != "none":
        _configured(box, tested=(before != "saved"), enabled=(before == "enabled"))

    async def _down(*_a, **_k):
        raise RuntimeError("mongo down")

    monkeypatch.setattr("sidecar.app.admin_audit_chain.append_admin_audit_entry", _down)
    stored = box["coll"].dump()
    FakeHostAgent.calls.clear()

    r = _call(box["client"], box["superadmin"], method, path)
    assert r.status_code == 503, (method, path, r.status_code, r.text[:300])
    assert "trail" in r.json()["detail"].lower()
    assert FakeHostAgent.calls == []
    assert box["coll"].dump() == stored


# --- Test button, enable rules (T25) ---


def test_issuer_mismatch_fails_the_test_and_enable_is_refused(box) -> None:
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    FakeHostAgent.test_mode = "issuer_mismatch"
    t = client.post(f"{BROKER}/test", headers=sa)
    assert t.status_code == 200 and t.json()["ok"] is False, t.text[:300]
    assert "issuer" in t.json()["detail"].lower()
    FakeHostAgent.calls.clear()
    e = client.post(f"{BROKER}/enable", headers=sa)
    assert e.status_code == 409, e.text[:300]
    assert FakeHostAgent.calls == []


def test_enable_after_a_connection_change_needs_a_new_test(box) -> None:
    client, sa = box["client"], box["superadmin"]
    _configured(box, tested=True)
    changed = BODY | {"token_url": f"{UP}/protocol/openid-connect/token2"}
    assert client.put(BROKER, headers=sa, json=changed).status_code == 200
    FakeHostAgent.calls.clear()
    e = client.post(f"{BROKER}/enable", headers=sa)
    assert e.status_code == 409, e.text[:300]
    assert FakeHostAgent.calls == []
    assert client.post(f"{BROKER}/test", headers=sa).json()["ok"] is True
    assert client.post(f"{BROKER}/enable", headers=sa).status_code == 200


def test_secret_change_also_needs_a_new_test(box) -> None:
    client, sa = box["client"], box["superadmin"]
    _configured(box, tested=True)
    assert client.put(BROKER, headers=sa, json=BODY | {"client_secret": SECRET + "-rotated"}).status_code == 200
    assert client.post(f"{BROKER}/enable", headers=sa).status_code == 409


def test_display_name_change_keeps_the_test(box) -> None:
    client, sa = box["client"], box["superadmin"]
    _configured(box, tested=True)
    assert client.put(BROKER, headers=sa, json=BODY | {"display_name": "Corp"}).status_code == 200
    assert client.post(f"{BROKER}/enable", headers=sa).status_code == 200


# --- The Test runs in keycloak-init (ruling W9-4 R2; T14, T16) ---


def test_test_runs_in_keycloak_init_and_the_sidecar_never_touches_the_network(box) -> None:
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=NAMED).status_code == 200
    t = client.post(f"{BROKER}/test", headers=sa)
    assert t.status_code == 200 and t.json()["ok"] is True, t.text[:300]
    tests = FakeHostAgent.tests()
    assert len(tests) == 1
    sent = tests[0]
    assert sent["alias"] == ALIAS and isinstance(sent["revision"], int)
    assert sent["settings"]["issuer"] == NAMED["issuer"]
    assert "client_secret" not in json.dumps(sent) and SECRET not in json.dumps(sent)
    assert not {"verify", "tls_verify", "insecure_skip_verify"} & set(sent["settings"])
    assert FakeNet.calls == [] and FakeNet.inits == []
    assert DNS_LOOKUPS == []


def test_save_accepts_a_name_without_looking_it_up(box) -> None:
    r = box["client"].put(BROKER, headers=box["superadmin"], json=NAMED)
    assert r.status_code == 200, r.text[:300]
    assert DNS_LOOKUPS == [] and FakeNet.calls == []


def test_test_result_is_written_back_to_mongo(box) -> None:
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    before = client.get(BROKER, headers=sa).json()
    assert before["test"]["state"] == "untested"
    assert client.post(f"{BROKER}/test", headers=sa).json()["ok"] is True
    got = client.get(BROKER, headers=sa).json()["test"]
    assert got["state"] == "tested" and got["ok"] is True and got.get("at")
    assert got["revision"] == before["apply"]["requested_revision"]
    assert '"test": {' in box["coll"].dump(), "the Test result is kept in Mongo identity_broker"


def test_test_failure_is_recorded_with_a_plain_detail(box) -> None:
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    FakeHostAgent.test_mode = "provider_down"
    t = client.post(f"{BROKER}/test", headers=sa)
    assert t.status_code == 200 and t.json()["ok"] is False
    got = client.get(BROKER, headers=sa).json()["test"]
    assert got["state"] == "failed" and got["detail"] == "could not reach the provider"


def test_test_with_the_host_agent_down_fails_plainly(box) -> None:
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    FakeHostAgent.mode = "unreachable"
    t = client.post(f"{BROKER}/test", headers=sa)
    assert t.status_code == 200, t.text[:300]
    assert t.json()["ok"] is False and "agent" in t.json()["detail"].lower()
    assert "Errno" not in t.text and "agent.sock" not in t.text
    FakeHostAgent.mode = "ok"
    assert client.post(f"{BROKER}/enable", headers=sa).status_code == 409


def test_a_test_result_for_another_revision_does_not_count(box) -> None:
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    FakeHostAgent.test_mode = "stale_revision"
    t = client.post(f"{BROKER}/test", headers=sa)
    assert t.status_code == 200 and t.json()["ok"] is False, t.text[:300]
    assert client.post(f"{BROKER}/enable", headers=sa).status_code == 409


# --- Redirect URI (T13) ---


def test_redirect_uri_is_fixed_on_management_origin(box) -> None:
    client, sa = box["client"], box["superadmin"]
    assert client.put(BROKER, headers=sa, json=BODY).status_code == 200
    r = client.get(
        BROKER,
        headers={**sa, "Host": "evil.example", "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http"},
    )
    assert r.status_code == 200, r.text[:300]
    assert r.json()["redirect_uri"] == f"{OUR_ISSUER}/broker/{ALIAS}/endpoint"


# --- SSRF (T14): save-time literal checks in the sidecar (no lookup); keycloak-init checks again ---


SSRF_LITERALS = [
    ("issuer", "https://169.254.169.254/realms/corp"),
    ("token_url", "https://169.254.169.254/latest/meta-data"),
    ("jwks_url", "https://127.0.0.1/certs"),
    ("authorization_url", "https://[::1]/auth"),
    ("issuer", "https://[::ffff:127.0.0.1]/realms/corp"),
    ("token_url", "https://[::ffff:169.254.169.254]/token"),
    ("jwks_url", "https://0.0.0.0/certs"),
    ("jwks_url", "https://224.0.0.1/certs"),
    ("token_url", "https://[fd00:ec2::254]/token"),
    ("authorization_url", "https://[fe80::1]/auth"),
    ("issuer", "https://2852039166/realms/corp"),  # 169.254.169.254 as one decimal number
    ("issuer", "http://203.0.113.10/realms/corp"),  # plain http
]
# Ruling R2d: the same numeric set in this file, test_w9_4_broker_representation.py and
# test_w9_4_broker_host.py (one shared refusal, sidecar/app/identity/broker_host.py).
NUMERIC_SSRF = [
    "0xa9fea9fe", "2130706433", "127.1", "0177.0.0.1", "[::ffff:169.254.169.254]", "127.0.0.1.",
    "[::127.0.0.1]", "[::169.254.169.254]",  # IPv4-compatible (ruling R2e)
    # Embedded IPv4 (code-start ruling): SIIT, NAT64 well-known and local-use, 6to4; a zone id.
    "[::ffff:0:169.254.169.254]", "[64:ff9b::169.254.169.254]", "[64:ff9b:1::a9fe:a9fe]", "[2002:a9fe:a9fe::]",
    "[::127.0.0.1%25eth0]",
    "[2001:0:cb00:710a::80ff:fffe]", "[2001:db8::5efe:169.254.169.254]",  # Teredo, ISATAP (ruling R3)
]
SSRF_LITERALS += [(f, f"https://{h}/realms/corp/x") for h in NUMERIC_SSRF for f in ("issuer", "jwks_url")]


@pytest.mark.parametrize("field,bad", SSRF_LITERALS, ids=[f"{f}={b}" for f, b in SSRF_LITERALS])
def test_provider_urls_refuse_internal_addresses_and_plain_http(box, field, bad) -> None:
    r = box["client"].put(BROKER, headers=box["superadmin"], json=BODY | {field: bad})
    assert r.status_code == 422, (field, bad, r.status_code, r.text[:300])
    assert FakeHostAgent.calls == [] and FakeNet.calls == [] and DNS_LOOKUPS == []
    assert box["coll"].docs == {}


@pytest.mark.parametrize(
    "host,category",
    [("169.254.169.254", "metadata"), ("[2002:a9fe:a9fe::]", "metadata"), ("[64:ff9b::7f00:1]", "loopback"),
     ("0177.0.0.1", "loopback"), ("[fe80::1%25eth0]", "link-local"), ("999.1.1.1", "not a valid address")],
)
def test_save_refusal_names_the_category(box, host, category) -> None:
    """Code-start ruling (re-review 3 P4): the 422 says why, not only that."""
    r = box["client"].put(BROKER, headers=box["superadmin"], json=BODY | {"jwks_url": f"https://{host}/certs"})
    assert r.status_code == 422 and category in r.text.lower(), (host, r.status_code, r.text[:300])
    assert FakeHostAgent.calls == [] and DNS_LOOKUPS == []


@pytest.mark.parametrize("host", ["keycloak", "sidecar-a", "mongo-rs-0"])
def test_save_refuses_dotless_service_names(box, host) -> None:
    """Keycloak resolves the provider's names itself at sign-in: a dotless name is an internal
    service, never a provider (same rule as keycloak-init's Test and parse_broker_request)."""
    r = box["client"].put(BROKER, headers=box["superadmin"], json=BODY | {"token_url": f"https://{host}/token"})
    assert r.status_code == 422 and "without a dot" in r.text, (host, r.status_code, r.text[:300])
    assert DNS_LOOKUPS == [] and FakeHostAgent.calls == [] and box["coll"].docs == {}


@pytest.mark.parametrize("host", ["[::203.0.113.10]", "[64:ff9b::203.0.113.10]", "[2002:cb00:710a::]"])
def test_save_allows_embedded_public_addresses(box, host) -> None:
    r = box["client"].put(BROKER, headers=box["superadmin"], json=BODY | {"jwks_url": f"https://{host}/certs"})
    assert r.status_code == 200, (host, r.status_code, r.text[:300])
    assert DNS_LOOKUPS == [] and FakeNet.calls == []


# Names, mixed answers, redirects and rebinding are checked where the fetch happens: keycloak-init's
# Test path (tests/scripts/test_w9_4_broker_representation.py, ``broker_discovery_test``).


# --- TLS (T15) ---


@pytest.mark.parametrize("extra", [{"tls_verify": False}, {"insecure_skip_verify": True}, {"verify": "no"}])
def test_no_tls_verification_switch_of_any_kind(box, extra) -> None:
    r = box["client"].put(BROKER, headers=box["superadmin"], json=BODY | extra)
    assert r.status_code == 422, (extra, r.status_code, r.text[:300])
    assert FakeHostAgent.calls == [] and box["coll"].docs == {}


# TLS verification of the Test is pinned on keycloak-init's side (``broker_tls_context``); the
# sidecar only forwards the saved settings, which can never carry a TLS switch (checked above and in
# test_test_runs_in_keycloak_init_and_the_sidecar_never_touches_the_network).


# --- Data plane (T18) ---


def test_routes_are_control_only_and_404_on_data_ports(box) -> None:
    from sidecar.app import admin_keycloak_broker as broker

    assert ("control", broker.router) in app_main.ROUTER_GROUPS
    for method, path in ROUTES + [("GET", PUBLIC_STATE)]:
        for port in (None, 8001, 8002):
            assert data_plane_path_allowed(method, path, port) is False, (method, path, port)
    client, sa = box["client"], box["superadmin"]
    assert client.get(BROKER, headers=sa).status_code == 200
    for port in (8001, 8002):
        r = client.get(f"http://testserver:{port}{BROKER}", headers=sa)
        assert r.status_code == 404, (port, r.status_code)
        assert client.get(f"http://testserver:{port}{PUBLIC_STATE}").status_code == 404


# --- Authorize parameters: one owner (ruling R2d; review B P2, review A P3) ----------------------


def test_authorize_params_have_one_owner_and_follow_the_cap(box, monkeypatch) -> None:
    """The console's authorize request takes kc_idp_hint and max_age only from here; max_age is the
    brokered session cap, so the Keycloak-side re-auth cannot drift from the console cap."""
    from sidecar.app import admin_keycloak_broker as broker

    monkeypatch.setattr(config_mod, "ADMIN_SSO_BROKER_MAX_AGE_SECONDS", 1800, raising=False)
    assert broker.broker_authorize_params(ALIAS) == {"kc_idp_hint": ALIAS, "max_age": 1800}
    _configured(box, tested=True, enabled=True)
    pub = box["client"].get(PUBLIC_STATE)
    assert pub.status_code == 200, pub.text[:300]
    assert pub.json()["authorize"] == {"kc_idp_hint": ALIAS, "max_age": config_mod.ADMIN_SSO_BROKER_MAX_AGE_SECONDS}


def test_no_authorize_params_while_the_provider_is_off(box) -> None:
    _configured(box, tested=True, enabled=False)
    pub = box["client"].get(PUBLIC_STATE)
    assert pub.status_code == 200, pub.text[:300]
    assert pub.json()["enabled"] is False and pub.json()["authorize"] is None
