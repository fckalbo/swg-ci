"""W2-PF16 / proof attempt 5 finding 29: Admin UI certificate follows a CA activation.

After confirm, an appliance-issued console certificate must be re-issued under the live CA
(and the Admin UI entrypoint mtime loop picks it up). An imported console certificate is the
customer's and must not change. The periodic check heals a stale appliance-issued leaf (a box
killed mid-confirm). A re-issue failure never rolls the CA back: it is logged and the existing
Certificates status tells the truth.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "scripts" / "runtime"
sys.path.insert(0, str(RUNTIME))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt import admin_ui as admin_ui_mod  # noqa: E402
from certmgmt.admin_ui import (  # noqa: E402
    CERT_SOURCE_CA,
    CERT_SOURCE_IMPORTED,
    CERT_SOURCE_MARKER,
    admin_ui_status_dict,
    certificate_config,
    run_admin_ui_leaf_rotation,
)
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402
from certmgmt.http_api import build_handler  # noqa: E402
from certmgmt.locks import ROTATE_LOCK  # noqa: E402

API_TOKEN_ENV = "CERT_ROTATOR_API_TOKEN"
TOKEN_HEADER = "X-Amastan-Cert-Token"
MGMT_IP = "192.0.2.10"


def _signed_by(cert: x509.Certificate, ca_pem: Path) -> bool:
    ca = load_pem_cert(ca_pem)
    if cert.issuer != ca.subject:
        return False
    try:
        ca.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except Exception:
        return False
    return True


def _write_source(cert_path: Path, source: str) -> None:
    (cert_path.parent / CERT_SOURCE_MARKER).write_text(source + "\n", encoding="utf-8")


class _ReloadOk:
    containers = MagicMock()


def _cfg(cert_dir: Path, ca_cert: Path, ca_key: Path) -> dict:
    cfg = certificate_config(
        "https",
        MGMT_IP,
        str(cert_dir / "admin-ui.crt"),
        str(cert_dir / "admin-ui.key"),
    )
    cfg.update(
        {
            "ca_cert": ca_cert,
            "ca_key": ca_key,
            "target_cert": cert_dir / "server.crt",
            "target_key": cert_dir / "server.key",
            "rotate_before_days": 7,
            "health_timeout": 1,
            "health_poll": 0.01,
            "admin_ui_scheme": "https",
        }
    )
    return cfg


def _box_with_admin_ui(
    tmp_path: Path, *, source: str = CERT_SOURCE_CA
) -> tuple[Path, Path, Path, Path, Path, bytes, bytes]:
    """Old CA live, Admin UI leaf under it, staged New CA ready to confirm."""
    certs = tmp_path / "certs"
    certs.mkdir()
    ca_crt, ca_key = certs / "ca.crt", certs / "ca.key"
    pem, key = generate_ca_pem(common_name="Old CA", valid_days=30, key_size=2048)
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    os.chmod(ca_key, 0o600)
    leaf, leaf_key = issue_leaf_pem("swg.local", ca_crt, ca_key, validity_days=30)
    (certs / "server.crt").write_text(leaf)
    (certs / "server.key").write_text(leaf_key)
    os.chmod(certs / "server.key", 0o640)
    chain, k8443 = issue_leaf_pem(
        "10.0.3.15",
        ca_crt,
        ca_key,
        dns_sans=["swg-sidecar.local"],
        ip_sans=["10.0.3.15"],
        validity_days=365,
        organization="AI-SWG",
    )
    (certs / "sidecar-8443.pem").write_text(k8443 + chain)
    public = certs / "public"
    public.mkdir()
    (public / "ca.crt").write_text(pem)
    (public / "server.crt").write_text(leaf)
    bump = certs / "tls-bump"
    bump.mkdir()
    (bump / "ca.crt").write_text(pem)
    (bump / "ca.key").write_text(key)
    os.chmod(bump / "ca.key", 0o440)
    os.chmod(bump, 0o2750)
    ca_lifecycle.sync_envoy_certs_copy(certs_dir=certs, strict=True)

    admin_pem, admin_key = issue_leaf_pem(
        MGMT_IP, ca_crt, ca_key, ip_sans=[MGMT_IP], validity_days=60
    )
    admin_crt = certs / "admin-ui.crt"
    admin_key_path = certs / "admin-ui.key"
    admin_crt.write_text(admin_pem)
    admin_key_path.write_text(admin_key)
    os.chmod(admin_key_path, 0o600)
    _write_source(admin_crt, source)
    old_admin_cert = admin_crt.read_bytes()
    old_admin_key = admin_key_path.read_bytes()

    ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt, ca_key=ca_key, body={"common_name": "New CA", "key_size": 2048}
    )
    return certs, ca_crt, ca_key, admin_crt, admin_key_path, old_admin_cert, old_admin_key


def _confirm_via_http(cfg: dict, *, monkeypatch: pytest.MonkeyPatch) -> dict:
    token = "t" * 40
    monkeypatch.setenv(API_TOKEN_ENV, token)
    handler = build_handler(
        cfg=cfg,
        request_leaf_rotate=lambda _opts=None: True,
        heartbeat_ok=lambda: True,
        rotate_lock=ROTATE_LOCK,
        request_admin_ui_import=None,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request(
            "POST",
            "/v1/certs/ca/rotate/confirm",
            body="{}",
            headers={"Content-Type": "application/json", TOKEN_HEADER: token},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        return {"status": resp.status, "body": body}
    finally:
        server.shutdown()


def test_status_not_healthy_for_stale_ca_issued_admin_ui(tmp_path: Path) -> None:
    """Certificates status must not say healthy while a ca-issued leaf fails the live CA."""
    certs = tmp_path / "certs"
    certs.mkdir()
    old_pem, old_key = generate_ca_pem("Old CA", key_size=2048)
    new_pem, new_key = generate_ca_pem("New CA", key_size=2048)
    ca_crt, ca_key = certs / "ca.crt", certs / "ca.key"
    ca_crt.write_text(old_pem)
    ca_key.write_text(old_key)
    leaf, leaf_key = issue_leaf_pem(MGMT_IP, ca_crt, ca_key, ip_sans=[MGMT_IP], validity_days=60)
    admin_crt = certs / "admin-ui.crt"
    admin_key = certs / "admin-ui.key"
    admin_crt.write_text(leaf)
    admin_key.write_text(leaf_key)
    _write_source(admin_crt, CERT_SOURCE_CA)
    ca_crt.write_text(new_pem)
    ca_key.write_text(new_key)
    cfg = _cfg(certs, ca_crt, ca_key)
    meta = admin_ui_status_dict(cfg)
    assert meta["source"] == CERT_SOURCE_CA
    assert meta["health"] != "healthy", meta


def test_confirm_reissues_ca_issued_admin_ui_under_new_ca(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(admin_ui_mod, "_reload_admin_ui_if_present", lambda client, c: (True, "test"))
    certs, ca_crt, ca_key, admin_crt, admin_key, old_cert, old_key = _box_with_admin_ui(
        tmp_path, source=CERT_SOURCE_CA
    )
    cfg = _cfg(certs, ca_crt, ca_key)
    out = _confirm_via_http(cfg, monkeypatch=monkeypatch)
    assert out["status"] == 200, out
    assert out["body"].get("ca_activated") is True
    assert admin_crt.read_bytes() != old_cert
    assert admin_key.read_bytes() != old_key
    leaf = x509.load_pem_x509_certificate(admin_crt.read_bytes())
    assert _signed_by(leaf, ca_crt)
    assert (admin_crt.parent / CERT_SOURCE_MARKER).read_text(encoding="utf-8").strip() == CERT_SOURCE_CA
    meta = admin_ui_status_dict(cfg)
    assert meta["health"] == "healthy", meta


def test_confirm_leaves_imported_admin_ui_byte_for_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(admin_ui_mod, "_reload_admin_ui_if_present", lambda client, c: (True, "test"))
    certs, ca_crt, ca_key, admin_crt, admin_key, old_cert, old_key = _box_with_admin_ui(
        tmp_path, source=CERT_SOURCE_IMPORTED
    )
    cfg = _cfg(certs, ca_crt, ca_key)
    out = _confirm_via_http(cfg, monkeypatch=monkeypatch)
    assert out["status"] == 200, out
    assert out["body"].get("ca_activated") is True
    assert admin_crt.read_bytes() == old_cert
    assert admin_key.read_bytes() == old_key
    assert (admin_crt.parent / CERT_SOURCE_MARKER).read_text(encoding="utf-8").strip() == CERT_SOURCE_IMPORTED


def test_periodic_check_heals_stale_ca_issued_admin_ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(admin_ui_mod, "_reload_admin_ui_if_present", lambda client, c: (True, "test"))
    certs = tmp_path / "certs"
    certs.mkdir()
    old_pem, old_key = generate_ca_pem("Old CA", key_size=2048)
    new_pem, new_key = generate_ca_pem("New CA", key_size=2048)
    ca_crt, ca_key = certs / "ca.crt", certs / "ca.key"
    ca_crt.write_text(old_pem)
    ca_key.write_text(old_key)
    leaf, leaf_key = issue_leaf_pem(MGMT_IP, ca_crt, ca_key, ip_sans=[MGMT_IP], validity_days=60)
    admin_crt = certs / "admin-ui.crt"
    admin_key = certs / "admin-ui.key"
    admin_crt.write_text(leaf)
    admin_key.write_text(leaf_key)
    _write_source(admin_crt, CERT_SOURCE_CA)
    old_cert = admin_crt.read_bytes()
    ca_crt.write_text(new_pem)
    ca_key.write_text(new_key)
    cfg = _cfg(certs, ca_crt, ca_key)
    assert run_admin_ui_leaf_rotation(cfg, _ReloadOk())
    assert admin_crt.read_bytes() != old_cert
    assert _signed_by(x509.load_pem_x509_certificate(admin_crt.read_bytes()), ca_crt)
    assert admin_ui_status_dict(cfg)["health"] == "healthy"


def test_failed_admin_ui_reissue_keeps_ca_activated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(admin_ui_mod, "_reload_admin_ui_if_present", lambda client, c: (False, "probe-failed"))
    certs, ca_crt, ca_key, admin_crt, admin_key, old_cert, old_key = _box_with_admin_ui(
        tmp_path, source=CERT_SOURCE_CA
    )
    cfg = _cfg(certs, ca_crt, ca_key)
    before_fp = fingerprint_sha256(load_pem_cert(ca_lifecycle.staged_ca_path(ca_crt)))
    with caplog.at_level(logging.ERROR):
        out = _confirm_via_http(cfg, monkeypatch=monkeypatch)
    assert out["status"] == 200, out
    assert out["body"].get("ca_activated") is True
    assert fingerprint_sha256(load_pem_cert(ca_crt)) == before_fp
    assert not _signed_by(x509.load_pem_x509_certificate(admin_crt.read_bytes()), ca_crt)
    meta = admin_ui_status_dict(cfg)
    assert meta["health"] != "healthy", meta
    assert any(
        "Admin UI" in r.message and r.levelno >= logging.ERROR for r in caplog.records
    ), [r.message for r in caplog.records]
