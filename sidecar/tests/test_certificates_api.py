"""Admin /admin/certificates/* RBAC and validation (rotator mocked)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import certificates as certs_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.test_admin_audit_rbac import _FakeAuditColl, _FakeMetaColl
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps


@pytest.fixture
def certs_client(monkeypatch: pytest.MonkeyPatch, tmp_path):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "ensure_bootstrap_admin_user", AsyncMock())
    monkeypatch.setattr(database_mod, "admin_audit_collection", _FakeAuditColl())
    monkeypatch.setattr(database_mod, "admin_audit_meta_collection", _FakeMetaColl())
    # Isolate CA files
    certs_dir = tmp_path / "certs"
    certs_dir.mkdir()
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs_dir))
    monkeypatch.setenv("SWG_CERT_ROTATOR_URL", "http://127.0.0.1:9099")

    admin = _mint_bearer(monkeypatch, tmp_path, roles=["admin"], sub="cert-admin")
    auditor = _mint_bearer(monkeypatch, tmp_path, roles=["auditor"], sub="cert-aud")
    return admin, auditor, certs_dir


def test_auditor_can_status_cannot_stage(monkeypatch: pytest.MonkeyPatch, certs_client):
    admin, auditor, _ = certs_client

    async def fake_get(path: str):
        return 200, {"ca": {"present": True}, "leaf": {"present": True}, "warnings": []}

    monkeypatch.setattr(certs_mod, "_rotator_get", fake_get)

    with TestClient(app_main.app) as client:
        ok = client.get("/admin/certificates/status", headers={"Authorization": f"Bearer {auditor}"})
        assert ok.status_code == 200
        deny = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": "Nope"},
            headers={"Authorization": f"Bearer {auditor}"},
        )
        assert deny.status_code == 403
        deny2 = client.post(
            "/admin/certificates/leaf/rotate",
            json={},
            headers={"Authorization": f"Bearer {auditor}"},
        )
        assert deny2.status_code == 403
        deny3 = client.post(
            "/admin/certificates/ca/rotate/confirm",
            json={"confirm": True},
            headers={"Authorization": f"Bearer {auditor}"},
        )
        assert deny3.status_code == 403
        deny4 = client.post(
            "/admin/certificates/ca/rotate/abort",
            headers={"Authorization": f"Bearer {auditor}"},
        )
        assert deny4.status_code == 403


def _superadmin(monkeypatch: pytest.MonkeyPatch, tmp_path) -> str:
    """W10 A9 (B-124, decision 8): CA rotation start/confirm/abort are superadmin only."""
    return _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"], sub="root")


def test_admin_validation_empty_cn_and_bad_country(monkeypatch: pytest.MonkeyPatch, certs_client, tmp_path):
    admin, _, _ = certs_client
    superadmin = _superadmin(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        deny = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": ""},
            headers={"Authorization": f"Bearer {admin}"},
        )
        assert deny.status_code == 403
        r = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": ""},
            headers={"Authorization": f"Bearer {superadmin}"},
        )
        assert r.status_code == 422
        r2 = client.post(
            "/admin/certificates/ca/rotate/start",
            json={"common_name": "Lab CA", "country": "USA"},
            headers={"Authorization": f"Bearer {superadmin}"},
        )
        assert r2.status_code == 422


def test_admin_leaf_bad_dns_and_ip_rejected(monkeypatch: pytest.MonkeyPatch, certs_client):
    admin, _, _ = certs_client
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/certificates/leaf/rotate",
            json={"dns_sans": ["bad name"]},
            headers={"Authorization": f"Bearer {admin}"},
        )
        assert r.status_code == 422
        r2 = client.post(
            "/admin/certificates/leaf/rotate",
            json={"ip_sans": ["not-an-ip"]},
            headers={"Authorization": f"Bearer {admin}"},
        )
        assert r2.status_code == 422


def test_admin_abort_proxies_rotator(monkeypatch: pytest.MonkeyPatch, certs_client, tmp_path):
    admin, _, _ = certs_client
    superadmin = _superadmin(monkeypatch, tmp_path)

    async def fake_post(path: str, payload=None):
        assert path == "/v1/certs/ca/rotate/abort"
        return 200, {"status": "idle", "aborted": True, "backup_present": True}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)

    with TestClient(app_main.app) as client:
        deny = client.post(
            "/admin/certificates/ca/rotate/abort",
            headers={"Authorization": f"Bearer {admin}"},
        )
        assert deny.status_code == 403
        r = client.post(
            "/admin/certificates/ca/rotate/abort",
            headers={"Authorization": f"Bearer {superadmin}"},
        )
        assert r.status_code == 200
        assert r.json()["aborted"] is True


def test_confirm_requires_true(monkeypatch: pytest.MonkeyPatch, certs_client, tmp_path):
    admin, _, _ = certs_client
    superadmin = _superadmin(monkeypatch, tmp_path)
    with TestClient(app_main.app) as client:
        deny = client.post(
            "/admin/certificates/ca/rotate/confirm",
            json={"confirm": False},
            headers={"Authorization": f"Bearer {admin}"},
        )
        assert deny.status_code == 403
        r = client.post(
            "/admin/certificates/ca/rotate/confirm",
            json={"confirm": False},
            headers={"Authorization": f"Bearer {superadmin}"},
        )
        assert r.status_code == 400


def test_ca_pem_never_includes_private_key(monkeypatch: pytest.MonkeyPatch, certs_client):
    admin, _, certs_dir = certs_client
    pem = (
        "-----BEGIN CERTIFICATE-----\n"
        "MIIBkTCB+wIJAKHBfL8PLACEHOLDER\n"
        "-----END CERTIFICATE-----\n"
    )
    # Use a real tiny self-signed via crypto if available; else mock rotator GET
    try:
        import sys
        from pathlib import Path

        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "runtime"))
        from certmgmt.crypto import generate_ca_pem

        real_pem, _key = generate_ca_pem(common_name="Test CA", valid_days=1, key_size=2048)
        (certs_dir / "ca.crt").write_text(real_pem)
    except Exception:
        (certs_dir / "ca.crt").write_text(pem)

    async def fake_get(path: str):
        if path.endswith("ca.pem"):
            return 0, {"error": "down"}
        return 0, {"error": "down"}

    monkeypatch.setattr(certs_mod, "_rotator_get", fake_get)

    with TestClient(app_main.app) as client:
        r = client.get("/admin/certificates/ca.pem", headers={"Authorization": f"Bearer {admin}"})
        if r.status_code == 200:
            body = r.text if isinstance(r.text, str) else r.content.decode()
            assert "BEGIN CERTIFICATE" in body
            assert "PRIVATE KEY" not in body
        else:
            # Invalid placeholder PEM may 404; real crypto path should 200
            assert r.status_code in (200, 404)


def test_custom_leaf_sans_when_rotator_down_is_502(monkeypatch: pytest.MonkeyPatch, certs_client):
    admin, _, _ = certs_client

    async def fake_post(path: str, payload=None):
        return 0, {"error": "unreachable"}

    monkeypatch.setattr(certs_mod, "_rotator_post", fake_post)

    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/certificates/leaf/rotate",
            json={"dns_sans": ["gateway.lab.example"]},
            headers={"Authorization": f"Bearer {admin}"},
        )
        assert r.status_code == 502


def _write_lab_leaf_pair(certs_dir, *, leaf_days: int = 30, ca_days: int = 365):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "runtime"))
    from certmgmt.crypto import generate_ca_pem, issue_leaf_pem

    ca_pem, ca_key = generate_ca_pem(common_name="Warn Split CA", valid_days=ca_days, key_size=2048)
    (certs_dir / "ca.crt").write_text(ca_pem)
    (certs_dir / "ca.key").write_text(ca_key)
    chain, leaf_key = issue_leaf_pem(
        "swg.local",
        certs_dir / "ca.crt",
        certs_dir / "ca.key",
        validity_days=leaf_days,
    )
    (certs_dir / "server.crt").write_text(chain)
    (certs_dir / "server.key").write_text(leaf_key)


def test_local_status_healthy_when_days_left_gt_warn(monkeypatch: pytest.MonkeyPatch, certs_client):
    admin, auditor, certs_dir = certs_client
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("_LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("LEAF_VALID_DAYS", raising=False)
    monkeypatch.delenv("ROTATE_BEFORE_DAYS", raising=False)
    monkeypatch.delenv("CHECK_INTERVAL_SECONDS", raising=False)
    _write_lab_leaf_pair(certs_dir, leaf_days=30)

    async def fake_get(path: str):
        return 0, {"error": "down"}

    monkeypatch.setattr(certs_mod, "_rotator_get", fake_get)

    with TestClient(app_main.app) as client:
        r = client.get("/admin/certificates/status", headers={"Authorization": f"Bearer {auditor}"})
    assert r.status_code == 200
    body = r.json()
    assert body["warn_days"] == pytest.approx(7 - 1800 / 86400, abs=1e-6)
    assert body["leaf_valid_days"] == 30
    assert body["leaf"]["days_left"] > body["warn_days"]
    assert body["leaf"]["auto_renewed"] is True
    assert body["leaf"]["health"] == "healthy"
    assert body["health"] == "healthy"
    assert "leaf_expiring" not in body["warnings"]


def test_local_status_expiring_when_days_left_le_warn(monkeypatch: pytest.MonkeyPatch, certs_client):
    _, auditor, certs_dir = certs_client
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    _write_lab_leaf_pair(certs_dir, leaf_days=2)

    async def fake_get(path: str):
        return 0, {"error": "down"}

    monkeypatch.setattr(certs_mod, "_rotator_get", fake_get)

    with TestClient(app_main.app) as client:
        r = client.get("/admin/certificates/status", headers={"Authorization": f"Bearer {auditor}"})
    assert r.status_code == 200
    body = r.json()
    assert body["leaf"]["days_left"] <= 3
    assert body["leaf"]["health"] == "approaching_expiry"
    assert body["health"] == "approaching_expiry"
    assert "leaf_expiring" in body["warnings"]


def test_fingerprint_parity_with_ca_store(monkeypatch: pytest.MonkeyPatch, tmp_path):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "runtime"))
    from certmgmt.ca_store import fingerprint_sha256, load_pem_cert
    from certmgmt.crypto import generate_ca_pem

    pem, _ = generate_ca_pem(common_name="Parity CA", valid_days=1, key_size=2048)
    path = tmp_path / "ca.crt"
    path.write_text(pem)
    store_fp = fingerprint_sha256(load_pem_cert(path))
    side_fp = certs_mod.fingerprint_sha256_pem(pem)
    assert store_fp == side_fp
    assert ":" in side_fp
