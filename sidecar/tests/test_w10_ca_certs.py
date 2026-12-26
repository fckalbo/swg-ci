"""W10 A9 + A33: CA rotation is superadmin only; renewing the gateway certificate keeps its names.

A9 (P2 security, B-124, founder decision 8): the CA rotation stage (start), confirm and abort routes
answer 403 to an admin; a superadmin gets the route's normal answer; lower roles stay refused. The
CLI calls those three routes with a superadmin token.

A33 (P2, B-123): the leaf rotate body refuses unknown fields with 422 (the console sent ``sans``,
which was silently dropped); ``dns_sans`` + ``ip_sans`` reach the rotator exactly as sent; an
automatic renewal reissues the leaf with every name the current leaf carries (none added, none
dropped).
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from fastapi.testclient import TestClient

from sidecar.app import certificates as certs_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_tasks_mongo import install_tasks_mongo
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_logs_api import _FakeRedis, _mint_bearer, _patch_lifespan_deps

REPO = Path(__file__).resolve().parents[2]
RUNTIME = REPO / "scripts" / "runtime"
if str(RUNTIME) not in sys.path:
    sys.path.insert(0, str(RUNTIME))

import cert_rotation_daemon as daemon  # noqa: E402
from certmgmt import crypto  # noqa: E402

# Standard seeded console subjects (fake_admin_users._STANDARD_ROLE_OVERRIDES).
ROLE_SUBJECTS = {
    "superadmin": "root",
    "admin": "cert-admin",
    "policy_editor": "editor1",
    "auditor": "cert-aud",
}

# (path, body, rotator answer) for each CA rotation route.
CA_ROUTES = {
    "start": (
        "/admin/certificates/ca/rotate/start",
        {"common_name": "Next CA"},
        {"status": "pending_confirm", "fingerprint_sha256": "AA:BB", "staged_at": "2026-12-24T10:00:00Z"},
    ),
    "confirm": (
        "/admin/certificates/ca/rotate/confirm",
        {"confirm": True},
        {"status": "active", "fingerprint_sha256": "AA:BB", "staged_at": "2026-12-24T10:00:00Z"},
    ),
    "abort": (
        "/admin/certificates/ca/rotate/abort",
        None,
        {"status": "idle", "aborted": True, "backup_present": True},
    ),
}


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch, tmp_path):
    from sidecar.app.tasks import store as task_store

    _patch_lifespan_deps(monkeypatch)
    install_tasks_mongo(monkeypatch, database_mod)
    monkeypatch.setattr(database_mod, "redis_client", _FakeRedis())
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    store = task_store.TaskStore(host_dir=None)
    monkeypatch.setattr("sidecar.app.tasks.store.get_store", lambda: store)
    task_store.reset_store_for_tests(store)
    certs_dir = tmp_path / "certs"
    certs_dir.mkdir()
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs_dir))
    monkeypatch.setenv("SWG_CERT_ROTATOR_URL", "http://127.0.0.1:9099")

    posts: list[tuple[str, dict | None]] = []

    async def fake_post(path: str, payload=None):
        posts.append((path, payload))
        for _route, (_path, _body, answer) in CA_ROUTES.items():
            if path == _path.replace("/admin/certificates", "/v1/certs"):
                return 200, dict(answer)
        if path == "/v1/certs/leaf/rotate":
            return 200, {"status": "ok", "leaf_rotated": True, "params": payload}
        return 500, {"error": "unexpected"}

    async def fake_get(path: str):
        return 200, {"status": "pending_confirm", "fingerprint_sha256": "AA:BB", "staged_at": "2026-12-24T10:00:00Z"}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)
    monkeypatch.setattr(certs_mod, "_rotator_get", fake_get)

    def headers(role: str) -> dict[str, str]:
        tok = _mint_bearer(monkeypatch, tmp_path, roles=[role], sub=ROLE_SUBJECTS[role], tenant_id="global")
        return {"Authorization": f"Bearer {tok}"}

    with TestClient(app_main.app) as client:
        yield client, headers, posts


def _post(client, route: str, headers: dict[str, str]):
    path, body, _answer = CA_ROUTES[route]
    if body is None:
        return client.post(path, headers=headers)
    return client.post(path, json=body, headers=headers)


# --- A9: CA rotation stage / confirm / abort are superadmin only --------------------------------


@pytest.mark.parametrize("route", sorted(CA_ROUTES))
def test_ca_rotation_route_refuses_admin(api, route: str) -> None:
    client, headers, posts = api
    r = _post(client, route, headers("admin"))
    assert r.status_code == 403, r.text
    assert posts == [], f"an admin request reached the rotator: {posts!r}"


@pytest.mark.parametrize("role", ["policy_editor", "auditor"])
@pytest.mark.parametrize("route", sorted(CA_ROUTES))
def test_ca_rotation_route_refuses_lower_roles(api, route: str, role: str) -> None:
    client, headers, posts = api
    r = _post(client, route, headers(role))
    assert r.status_code == 403, r.text
    assert posts == []


@pytest.mark.parametrize("route", sorted(CA_ROUTES))
def test_ca_rotation_route_superadmin_gets_normal_answer(api, route: str) -> None:
    client, headers, posts = api
    path, _body, answer = CA_ROUTES[route]
    r = _post(client, route, headers("superadmin"))
    assert r.status_code == 200, r.text
    for key, value in answer.items():
        assert r.json().get(key) == value, r.json()
    assert [p for p, _ in posts] == [path.replace("/admin/certificates", "/v1/certs")]


def test_ca_rotation_admin_refused_before_body_validation(api) -> None:
    """An admin learns nothing from validation: an invalid stage body is still 403, not 422."""
    client, headers, posts = api
    r = client.post("/admin/certificates/ca/rotate/start", json={"common_name": ""}, headers=headers("admin"))
    assert r.status_code == 403, r.text
    r2 = client.post("/admin/certificates/ca/rotate/confirm", json={"confirm": False}, headers=headers("admin"))
    assert r2.status_code == 403, r2.text
    assert posts == []


def test_leaf_rotate_stays_admin(api) -> None:
    """A9 changes only the three CA routes: an admin still renews the gateway certificate."""
    client, headers, posts = api
    r = client.post("/admin/certificates/leaf/rotate", json={}, headers=headers("admin"))
    assert r.status_code == 200, r.text
    assert posts == [("/v1/certs/leaf/rotate", {})]


def _cli():
    spec = importlib.util.spec_from_file_location("swg_admin_cli_w10_ca_certs", REPO / "scripts/ops/swg-admin.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_swg_admin_ca_commands_use_a_superadmin_token(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _cli()
    calls: list[tuple] = []

    def fake_call(method, path, *, body=None, query=None, auth=True, roles=None, timeout=30.0):
        calls.append((method, path, roles))
        return 0

    monkeypatch.setattr(mod, "_json_call_with_roles", fake_call)
    assert mod.main(["configure", "certs", "ca-start", "--common-name", "Next CA"]) == 0
    assert mod.main(["configure", "certs", "ca-confirm", "--confirm"]) == 0
    assert mod.main(["configure", "certs", "ca-abort"]) == 0
    assert mod.main(["configure", "certs", "leaf-rotate", "--dns-sans", "gw.example.com"]) == 0
    assert calls == [
        ("POST", "/admin/certificates/ca/rotate/start", "superadmin"),
        ("POST", "/admin/certificates/ca/rotate/confirm", "superadmin"),
        ("POST", "/admin/certificates/ca/rotate/abort", "superadmin"),
        ("POST", "/admin/certificates/leaf/rotate", None),  # leaf renew stays on the default admin roles
    ]


# --- A33: the names typed reach the rotator; unknown fields are refused --------------------------


def test_leaf_rotate_dns_and_ip_sans_reach_rotator_exactly(api) -> None:
    client, headers, posts = api
    body = {
        "dns_sans": ["gateway.example.com", "proxy.example.com"],
        "ip_sans": ["10.0.0.5", "fd00::1"],
        "validity_days": 90,
    }
    r = client.post("/admin/certificates/leaf/rotate", json=body, headers=headers("admin"))
    assert r.status_code == 200, r.text
    assert posts == [("/v1/certs/leaf/rotate", body)]


@pytest.mark.parametrize("field", ["sans", "dns_names", "ip_addresses"])
def test_leaf_rotate_unknown_field_is_422(api, field: str) -> None:
    client, headers, posts = api
    r = client.post(
        "/admin/certificates/leaf/rotate",
        json={field: ["gateway.example.com"], "validity_days": 90},
        headers=headers("admin"),
    )
    assert r.status_code == 422, r.text
    assert posts == [], f"a body with an unknown field reached the rotator: {posts!r}"


# --- A33: automatic renewal keeps the current leaf's names --------------------------------------


def _sans(cert_path: Path) -> tuple[list[str], list[str]]:
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return (
        [str(v) for v in ext.get_values_for_type(x509.DNSName)],
        [str(v) for v in ext.get_values_for_type(x509.IPAddress)],
    )


def _renewal_cfg(tmp_path: Path, *, leaf_days: int) -> dict:
    certs = tmp_path / "certs"
    certs.mkdir()
    ca_pem, ca_key = crypto.generate_ca_pem("W10 Test CA", valid_days=90, key_size=2048)
    (certs / "ca.crt").write_text(ca_pem, encoding="utf-8")
    (certs / "ca.key").write_text(ca_key, encoding="utf-8")
    chain, key = crypto.issue_leaf_pem(
        "swg.local",
        certs / "ca.crt",
        certs / "ca.key",
        dns_sans=["gateway.example.com", "proxy.example.com"],
        ip_sans=["10.0.0.5", "fd00::1"],
        validity_days=leaf_days,
    )
    (certs / "server.crt").write_text(chain, encoding="utf-8")
    (certs / "server.key").write_text(key, encoding="utf-8")
    return {
        "target_cert": certs / "server.crt",
        "target_key": certs / "server.key",
        "ca_cert": certs / "ca.crt",
        "ca_key": certs / "ca.key",
        "rotate_before_days": 7,
        "check_interval_seconds": 1800,
        "envoy_containers": ["envoy-a"],
        "metrics_port": 0,
        "health_timeout": 1,
        "health_poll": 0.01,
        "force_file": None,
    }


EXPECTED_DNS = ["swg.local", "gateway.example.com", "proxy.example.com"]
EXPECTED_IP = ["10.0.0.5", "fd00::1"]


def test_automatic_renewal_keeps_custom_dns_and_ip_sans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The 30-minute check renews a leaf that is due (5 days < 7) with the same names."""
    cfg = _renewal_cfg(tmp_path, leaf_days=5)
    monkeypatch.setenv("CERT_EVENTS_FILE", str(tmp_path / "events.json"))
    assert _sans(cfg["target_cert"]) == (EXPECTED_DNS, EXPECTED_IP)
    before = cfg["target_cert"].read_text(encoding="utf-8")

    daemon._tick(cfg)

    assert cfg["target_cert"].read_text(encoding="utf-8") != before, "the due leaf was not renewed"
    dns, ips = _sans(cfg["target_cert"])
    assert dns == EXPECTED_DNS, f"renewal changed the DNS names: {dns!r}"
    assert ips == EXPECTED_IP, f"renewal changed the IP names: {ips!r}"


def test_renew_with_only_a_lifetime_keeps_custom_sans(tmp_path: Path) -> None:
    """A renew that names no identity (console with the names left empty) keeps the names too."""
    from certmgmt import leaf_rotator

    cfg = _renewal_cfg(tmp_path, leaf_days=30)
    assert leaf_rotator.run_leaf_rotation(cfg, None, {"validity_days": 31}) is True
    assert _sans(cfg["target_cert"]) == (EXPECTED_DNS, EXPECTED_IP)
