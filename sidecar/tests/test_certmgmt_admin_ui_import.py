from __future__ import annotations

import json
import socket
import ssl
import sys
import threading
import time
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from cryptography import x509

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.admin_ui import (  # noqa: E402
    certificate_config,
    import_admin_ui_certificate,
    run_admin_ui_leaf_rotation,
)
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402
from certmgmt.http_api import build_handler  # noqa: E402
from certmgmt.locks import ROTATE_LOCK  # noqa: E402

# cert-rotator refuses every POST without CERT_ROTATOR_API_TOKEN (F-003, fail closed).
API_TOKEN_ENV = "CERT_ROTATOR_API_TOKEN"
TOKEN_HEADER = "X-Amastan-Cert-Token"


class _LocalTlsServer:
    def __init__(self, cert_path: Path, key_path: Path) -> None:
        self.cert_path = cert_path
        self.key_path = key_path
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()

        def accept_loop() -> None:
            while not self._stop.is_set():
                try:
                    self._sock.settimeout(0.5)
                    conn, _ = self._sock.accept()
                except (TimeoutError, OSError):
                    continue
                try:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.load_cert_chain(str(self.cert_path), str(self.key_path))
                    tls = ctx.wrap_socket(conn, server_side=True)
                    tls.send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    tls.close()
                except OSError:
                    conn.close()

        self._thread = threading.Thread(target=accept_loop, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        self._sock.close()


class _ReloadOkClient:
    containers = MagicMock()

    def __init__(self) -> None:
        container = MagicMock(
            name="admin-ui",
            attrs={"State": {"Status": "running", "Health": {"Status": "healthy"}}},
        )
        container.kill = MagicMock()
        container.exec_run = MagicMock(return_value=(0, (b"", None)))
        self.containers.get.return_value = container
        self.containers.list.return_value = []


def _issue_admin_ui_pem(cert_dir: Path, mgmt_ip: str, fqdn: str = "") -> tuple[Path, Path]:
    ca_cert = cert_dir / "ca.crt"
    ca_key = cert_dir / "ca.key"
    ca_pem, key_pem = generate_ca_pem("Test Pilot CA", key_size=2048)
    ca_cert.write_text(ca_pem, encoding="utf-8")
    ca_key.write_text(key_pem, encoding="utf-8")
    dns_sans = [fqdn] if fqdn else []
    leaf_pem, leaf_key = issue_leaf_pem(
        fqdn or mgmt_ip,
        ca_cert,
        ca_key,
        dns_sans=dns_sans,
        ip_sans=[mgmt_ip],
        validity_days=30,
    )
    out_cert = cert_dir / "admin-ui.crt"
    out_key = cert_dir / "admin-ui.key"
    out_cert.write_text(leaf_pem, encoding="utf-8")
    out_key.write_text(leaf_key, encoding="utf-8")
    return out_cert, out_key


@pytest.fixture
def admin_ui_tls_probe_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    cert_path, key_path = _issue_admin_ui_pem(cert_dir, "192.0.2.10")
    server = _LocalTlsServer(cert_path, key_path)
    monkeypatch.setenv("ADMIN_UI_TLS_PROBE_HOST", "127.0.0.1")
    monkeypatch.setenv("ADMIN_UI_TLS_PROBE_PORT", str(server.port))
    yield cert_dir, cert_path, key_path, server
    server.close()


def test_fqdn_dns_san_on_issue_and_rotation_on_fqdn_change(
    admin_ui_tls_probe_env, monkeypatch: pytest.MonkeyPatch
):
    cert_dir, _, _, server = admin_ui_tls_probe_env
    _issue_admin_ui_pem(cert_dir, "192.0.2.10")
    ca_cert = cert_dir / "ca.crt"
    ca_key = cert_dir / "ca.key"
    cfg = certificate_config(
        "https",
        "192.0.2.10",
        str(cert_dir / "admin-ui.crt"),
        str(cert_dir / "admin-ui.key"),
        "admin.example.test",
    )
    cfg.update(
        {
            "ca_cert": ca_cert,
            "ca_key": ca_key,
            "rotate_before_days": 7,
            "health_timeout": 1,
            "health_poll": 0.01,
        }
    )
    assert run_admin_ui_leaf_rotation(cfg, _ReloadOkClient())
    leaf = x509.load_pem_x509_certificate((cert_dir / "admin-ui.crt").read_bytes())
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert any(isinstance(x, x509.DNSName) and str(x.value) == "admin.example.test" for x in sans)

    cfg["admin_ui_fqdn"] = "admin2.example.test"
    server.close()
    new_server = _LocalTlsServer(cert_dir / "admin-ui.crt", cert_dir / "admin-ui.key")
    monkeypatch.setenv("ADMIN_UI_TLS_PROBE_PORT", str(new_server.port))
    try:
        assert run_admin_ui_leaf_rotation(cfg, _ReloadOkClient())
    finally:
        new_server.close()
    leaf2 = x509.load_pem_x509_certificate((cert_dir / "admin-ui.crt").read_bytes())
    sans2 = leaf2.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert any(isinstance(x, x509.DNSName) and str(x.value) == "admin2.example.test" for x in sans2)


def test_admin_ui_import_http_handler_completes_under_rotate_lock(admin_ui_tls_probe_env, monkeypatch):
    token = "t" * 40
    monkeypatch.setenv(API_TOKEN_ENV, token)
    cert_dir, cert_path, key_path, _server = admin_ui_tls_probe_env
    ca_cert = cert_dir / "ca.crt"
    ca_key = cert_dir / "ca.key"
    cfg = certificate_config("https", "192.0.2.10", str(cert_path), str(key_path))
    cfg.update(
        {
            "ca_cert": ca_cert,
            "ca_key": ca_key,
            "target_cert": ca_cert,
            "target_key": ca_key,
            "admin_ui_scheme": "https",
            "health_timeout": 1,
            "health_poll": 0.01,
        }
    )
    client = _ReloadOkClient()
    pem_cert = cert_path.read_text(encoding="utf-8")
    pem_key = key_path.read_text(encoding="utf-8")

    def _import(cert_pem: str, key_pem: str) -> dict:
        return import_admin_ui_certificate(cfg, client, cert_pem=cert_pem, key_pem=key_pem)

    handler = build_handler(
        cfg=cfg,
        request_leaf_rotate=lambda _opts=None: True,
        heartbeat_ok=lambda: True,
        rotate_lock=ROTATE_LOCK,
        request_admin_ui_import=_import,
    )

    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    error: list[BaseException] = []

    def _call() -> None:
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            body = json.dumps({"cert_pem": pem_cert, "key_pem": pem_key})
            conn.request(
                "POST",
                "/v1/certs/admin-ui/import",
                body=body,
                headers={"Content-Type": "application/json", TOKEN_HEADER: token},
            )
            resp = conn.getresponse()
            assert resp.status == 200, resp.read()
        except BaseException as exc:  # pragma: no cover
            error.append(exc)

    t = threading.Thread(target=_call)
    t.start()
    t.join(timeout=5)
    server.shutdown()
    if error:
        raise error[0]
    assert not t.is_alive()
