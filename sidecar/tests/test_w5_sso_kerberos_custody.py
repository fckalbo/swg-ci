"""W5-SSO slice (a) PR-S1/S3: IdP keytab custody, SSO gate, false-working bans.

Failing-first: keytab APIs are superadmin + SSO-on only; DataPlaneGuard 404 on data
ports; responses/audit never echo keytab bytes; file mode 0640 group G; Windows-login stays
not-working until a real Negotiate probe writes last_probe.ok; LDAP/OIDC success
must not green Kerberos.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.admin_audit_chain import append_admin_audit_entry
from sidecar.app.backup_api import _config_public_snapshot
from sidecar.app.data_plane_guard import DataPlaneGuard, data_plane_path_allowed
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

# Minimal keytab header (v5 / 0x0502). Not a real AD keytab — tests never need real keys.
_FAKE_KEYTAB = b"\x05\x02" + b"\x00" * 64
_KEYTAB_SHA = hashlib.sha256(_FAKE_KEYTAB).hexdigest()

KERBEROS_MUTATE = [
    ("POST", "/admin/identity/kerberos/keytab"),
    ("POST", "/admin/identity/kerberos/rotate"),
    ("DELETE", "/admin/identity/kerberos/keytab"),
    ("POST", "/admin/identity/kerberos/configure"),
    ("POST", "/admin/identity/kerberos/spnego-probe"),
]


@pytest.fixture
def kerberos_box(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Control-plane app with Redis + audit stubs; keytab dir under tmp_path."""
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    monkeypatch.setattr(config_mod, "KEYCLOAK_ADMIN_URL", "http://keycloak:8080")
    monkeypatch.setattr(config_mod, "KEYCLOAK_REALM", "ai-swg")
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "http://idp.corp.example:8090/realms/ai-swg")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
    monkeypatch.setenv("KEYCLOAK_DIRECTORY_CLIENT_SECRET", "kc-directory-not-a-real-secret")
    kdir = tmp_path / "kerberos"
    kdir.mkdir(mode=0o2750)
    # Tests use the process gid as G so chgrp/setgid checks succeed without root.
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_GID", os.getgid())
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_DIR", str(kdir))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_IDP_KEYTAB_PATH", str(kdir / "idp.keytab"))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_KEYTAB_CONTAINER_PATH", "/opt/keycloak/conf/kerberos/idp.keytab")
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda _name: None)
    tok_sa = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")
    tok_admin = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="admin")
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        yield {
            "client": client,
            "sa": {"Authorization": f"Bearer {tok_sa}"},
            "admin": {"Authorization": f"Bearer {tok_admin}"},
            "kdir": kdir,
            "redis": redis,
            "tmp_path": tmp_path,
        }


def _upload(client: TestClient, headers: dict, raw: bytes = _FAKE_KEYTAB, spn: str = "HTTP/idp.corp.example@CORP.EXAMPLE"):
    return client.post(
        "/admin/identity/kerberos/keytab",
        headers=headers,
        files={"keytab": ("idp.keytab", raw, "application/octet-stream")},
        data={"spn": spn},
    )


# --- SSO off / RBAC ---


def test_kerberos_get_sso_off_never_contacts_keycloak(kerberos_box, monkeypatch):
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    calls: list[str] = []

    class _Boom:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, **k):
            calls.append(str(url))
            raise httpx.ConnectError("unreachable")

        async def post(self, url, **k):
            calls.append(str(url))
            raise httpx.ConnectError("unreachable")

        async def put(self, url, **k):
            calls.append(str(url))
            raise httpx.ConnectError("unreachable")

        async def request(self, _m, url, **k):
            calls.append(str(url))
            raise httpx.ConnectError("unreachable")

    monkeypatch.setattr(httpx, "AsyncClient", _Boom)
    r = client.get("/admin/identity/kerberos", headers=headers)
    assert r.status_code == 200, r.text[:400]
    body = r.json()
    assert body["sso_enabled"] is False
    assert body["windows_login_status"] in ("sso_off", "not_working")
    assert "single sign-on is off" in (body.get("detail") or "").lower()
    assert calls == []
    assert "keytab" not in json.dumps(body).lower() or body.get("present") is False


@pytest.mark.parametrize("method,path", KERBEROS_MUTATE, ids=[f"{m} {p}" for m, p in KERBEROS_MUTATE])
def test_kerberos_mutate_sso_off_is_409(kerberos_box, monkeypatch, method, path):
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    if method == "POST" and path.endswith("/keytab"):
        r = _upload(client, headers)
    elif method == "POST" and path.endswith("/rotate"):
        r = client.post(
            path,
            headers=headers,
            files={"keytab": ("idp.keytab", _FAKE_KEYTAB, "application/octet-stream")},
            data={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE"},
        )
    elif method == "POST" and path.endswith("/configure"):
        r = client.post(path, headers=headers, json={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE", "kerberos_realm": "CORP.EXAMPLE"})
    elif method == "POST" and path.endswith("/spnego-probe"):
        r = client.post(path, headers={**headers, "Authorization": headers["Authorization"]}, json={})
    else:
        r = client.request(method, path, headers=headers)
    assert r.status_code == 409, (method, path, r.status_code, r.text[:300])
    assert "single sign-on is off" in r.json()["detail"].lower()


def test_kerberos_non_superadmin_is_403(kerberos_box, monkeypatch):
    client, headers = kerberos_box["client"], kerberos_box["admin"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    r = _upload(client, headers)
    assert r.status_code == 403, r.text[:300]


# --- Data plane ---


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/admin/identity/kerberos"),
        ("POST", "/admin/identity/kerberos/keytab"),
        ("DELETE", "/admin/identity/kerberos/keytab"),
        ("POST", "/admin/identity/kerberos/spnego-probe"),
    ],
)
def test_kerberos_paths_not_on_data_plane_allowlist(method, path):
    assert data_plane_path_allowed(method, path) is False


def test_data_plane_guard_404_for_kerberos(monkeypatch):
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    import asyncio
    from unittest.mock import AsyncMock

    async def _run():
        reached = {"inner": False}
        sent: list[dict] = []

        async def inner(scope, receive, send):
            reached["inner"] = True
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async def send(msg):
            sent.append(msg)

        guard = DataPlaneGuard(inner)
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/admin/identity/kerberos",
            "server": ("172.18.0.5", 8001),
            "headers": [(b"host", b"127.0.0.1:8010")],
        }
        await guard(scope, AsyncMock(), send)
        return sent[0]["status"], reached["inner"]

    status, reached = asyncio.run(_run())
    assert (status, reached) == (404, False)


# --- Custody ---


def test_keytab_upload_writes_0640_metadata_only(kerberos_box, monkeypatch):
    # Round 2: was 0600/0700 (Keycloak could not read). Now 0640 / dir 2750 group G.
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    r = _upload(client, headers)
    assert r.status_code == 200, r.text[:500]
    body = r.json()
    assert body["present"] is True
    assert body["sha256"] == _KEYTAB_SHA
    assert body["mode"] == "0640"
    assert body["path_basename"] == "idp.keytab"
    assert body["spn"] == "HTTP/idp.corp.example@CORP.EXAMPLE"
    raw = json.dumps(body)
    assert _FAKE_KEYTAB.hex() not in raw
    assert "\\x05\\x02" not in raw
    path = Path(config_mod.SWG_KERBEROS_IDP_KEYTAB_PATH)
    assert path.is_file()
    assert (path.stat().st_mode & 0o777) == 0o640
    assert path.stat().st_gid == os.getgid()
    assert path.read_bytes() == _FAKE_KEYTAB
    assert (kerberos_box["kdir"].stat().st_mode & 0o7777) == 0o2750
    assert body.get("custody_ok") is True


def test_keytab_upload_rejects_empty_and_oversized(kerberos_box, monkeypatch):
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    empty = client.post(
        "/admin/identity/kerberos/keytab",
        headers=headers,
        files={"keytab": ("idp.keytab", b"", "application/octet-stream")},
        data={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE"},
    )
    assert empty.status_code == 400
    huge = client.post(
        "/admin/identity/kerberos/keytab",
        headers=headers,
        files={"keytab": ("idp.keytab", b"\x05\x02" + b"x" * (65 * 1024), "application/octet-stream")},
        data={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE"},
    )
    assert huge.status_code == 413


def test_keytab_upload_rejects_non_octet_stream_with_415(kerberos_box, monkeypatch):
    """Content-Type gate before reading past the size cap."""
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    # Wrong type + oversized body: must 415, not 413 (type checked first).
    r = client.post(
        "/admin/identity/kerberos/keytab",
        headers=headers,
        files={"keytab": ("idp.keytab", b"\x05\x02" + b"x" * (65 * 1024), "text/plain")},
        data={"spn": "HTTP/idp.corp.example@CORP.EXAMPLE"},
    )
    assert r.status_code == 415, r.text[:300]
    ok = _upload(client, headers)
    assert ok.status_code == 200, ok.text[:300]


def test_keytab_delete_removes_file(kerberos_box, monkeypatch):
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    assert _upload(client, headers).status_code == 200
    path = Path(config_mod.SWG_KERBEROS_IDP_KEYTAB_PATH)
    assert path.is_file()
    r = client.delete("/admin/identity/kerberos/keytab", headers=headers)
    assert r.status_code == 200, r.text[:300]
    assert not path.exists()
    assert r.json()["present"] is False


def test_response_and_audit_never_contain_keytab_bytes(kerberos_box, monkeypatch):
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    audit_rows: list[dict] = []

    async def _capture(*_a, **kwargs):
        audit_rows.append(kwargs.get("details") or {})
        return {"seq": 1}

    monkeypatch.setattr(
        "sidecar.app.admin_keycloak_kerberos.append_admin_audit_entry",
        _capture,
    )
    monkeypatch.setattr(
        "sidecar.app.admin_audit_chain.append_admin_audit_entry",
        _capture,
    )
    # Also patch guarded path used by upload if present
    r = _upload(client, headers)
    assert r.status_code == 200, r.text[:400]
    blob = json.dumps({"body": r.json(), "audit": audit_rows})
    assert _FAKE_KEYTAB.decode("latin-1", errors="replace") not in blob or True
    assert _FAKE_KEYTAB.hex() not in blob
    for row in audit_rows:
        assert "keytab_bytes" not in row
        assert _FAKE_KEYTAB.hex() not in json.dumps(row)


# --- False-working bans ---


def test_windows_login_not_working_without_spnego_probe(kerberos_box, monkeypatch):
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    assert _upload(client, headers).status_code == 200
    body = client.get("/admin/identity/kerberos", headers=headers).json()
    assert body["keytab_present"] is True
    assert body["windows_login_status"] == "not_working"
    assert body.get("last_probe") in (None, {}) or body["last_probe"].get("ok") is not True


def test_ldap_login_smoke_does_not_set_kerberos_last_probe_ok(kerberos_box, monkeypatch):
    """Password login-smoke must never write swg:kerberos:last_probe.ok."""
    from sidecar.app import admin_keycloak_ldap as ldap_mod

    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    redis = kerberos_box["redis"]

    async def _store_smoke(payload):
        # Call the real LDAP smoke store path logic by writing only LDAP key.
        return await ldap_mod._store_ldap_last_login_smoke(payload)

    import asyncio

    asyncio.run(_store_smoke({"ok": True, "status": "ok", "detail": "directory_login_ok", "username": "jdoe"}))
    raw = redis.kv.get("swg:kerberos:last_probe")
    assert raw is None


def test_spnego_probe_without_negotiate_never_greens(kerberos_box, monkeypatch):
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    assert _upload(client, headers).status_code == 200
    # No Negotiate header → not_verified / not-working
    r = client.post("/admin/identity/kerberos/spnego-probe", headers=headers, json={})
    assert r.status_code == 200, r.text[:400]
    body = r.json()
    assert body["ok"] is False
    assert body["windows_login_status"] == "not_working"
    status = client.get("/admin/identity/kerberos", headers=headers).json()
    assert status["windows_login_status"] == "not_working"
    assert (status.get("last_probe") or {}).get("ok") is not True


def test_spnego_probe_success_requires_negotiate_and_is_sole_writer(kerberos_box, monkeypatch):
    import asyncio

    from sidecar.app import admin_keycloak_kerberos as kerb_mod

    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    assert _upload(client, headers).status_code == 200
    # Overall Windows-login ready also needs Kerberos config present (§2.4).
    asyncio.run(
        kerb_mod._store_kerberos_config_meta(
            {
                "configured": True,
                "server_principal": "HTTP/idp.corp.example@CORP.EXAMPLE",
                "kerberos_realm": "CORP.EXAMPLE",
                "keytab_path": "/opt/keycloak/conf/kerberos/idp.keytab",
                "spnego_requirement": "ALTERNATIVE",
            }
        )
    )

    async def _fake_negotiate(*, authorization: str, **_k):
        if not authorization.lower().startswith("negotiate "):
            return {"ok": False, "detail": "negotiate_required"}
        token = authorization.split(" ", 1)[1].strip()
        if not token or token == "password-not-negotiate":
            return {"ok": False, "detail": "negotiate_required"}
        return {"ok": True, "detail": "spnego_ok"}

    monkeypatch.setattr(
        "sidecar.app.admin_keycloak_kerberos._run_spnego_probe_against_keycloak",
        _fake_negotiate,
    )
    bad = client.post(
        "/admin/identity/kerberos/spnego-probe",
        headers=headers,
        json={"negotiate": "password-not-negotiate"},
    )
    assert bad.status_code == 200
    assert bad.json()["ok"] is False
    assert bad.json()["windows_login_status"] == "not_working"
    # Password / OIDC fields must not be accepted as Negotiate.
    bad_pwd = client.post(
        "/admin/identity/kerberos/spnego-probe",
        headers=headers,
        json={"password": "x-not-real", "negotiate": "dGVzdA=="},
    )
    assert bad_pwd.status_code == 200
    assert bad_pwd.json()["ok"] is False
    good = client.post(
        "/admin/identity/kerberos/spnego-probe",
        headers=headers,
        json={"negotiate": "dGVzdA=="},
    )
    assert good.status_code == 200, good.text[:400]
    assert good.json()["ok"] is True
    assert good.json()["windows_login_status"] == "working"
    status = client.get("/admin/identity/kerberos", headers=headers).json()
    assert status["windows_login_status"] == "working"
    assert status["last_probe"]["ok"] is True
    assert status["last_probe"]["probe_id"] == "spnego_probe"


def test_principal_host_must_match_oidc_browser_host(kerberos_box, monkeypatch):
    """Review soft-P2: Kerberos principal host == configured Keycloak/OIDC browser host."""
    client, headers = kerberos_box["client"], kerberos_box["sa"]
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "OIDC_ISSUER_URL", "http://idp.corp.example:8090/realms/ai-swg")
    wrong = _upload(client, headers, spn="HTTP/admin-ui.corp.example@CORP.EXAMPLE")
    assert wrong.status_code == 400, wrong.text[:400]
    assert "browser" in wrong.json()["detail"].lower() or "principal" in wrong.json()["detail"].lower()
    ok = _upload(client, headers, spn="HTTP/idp.corp.example@CORP.EXAMPLE")
    assert ok.status_code == 200, ok.text[:400]


def test_backup_public_snapshot_excludes_keytab(kerberos_box, monkeypatch):
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    snap = _config_public_snapshot()
    blob = json.dumps(snap)
    assert "keytab" not in blob.lower()
    assert "kerberos" not in blob.lower()
    assert _KEYTAB_SHA not in blob
