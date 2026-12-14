from __future__ import annotations

import socket
import ssl
import sys
import threading
import time
from pathlib import Path

import pytest
from cryptography import x509

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.admin_ui_tls_probe import poll_served_fingerprint, probe_tls_cert_sha256  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402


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


def test_probe_tls_cert_sha256_matches_local_listener(tmp_path: Path):
    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    ca_cert = cert_dir / "ca.crt"
    ca_key = cert_dir / "ca.key"
    ca_pem, ca_key_pem = generate_ca_pem("TLS probe CA", key_size=2048)
    ca_cert.write_text(ca_pem, encoding="utf-8")
    ca_key.write_text(ca_key_pem, encoding="utf-8")
    leaf_pem, leaf_key = issue_leaf_pem(
        "127.0.0.1", ca_cert, ca_key, ip_sans=["127.0.0.1"], validity_days=30
    )
    cert_path = cert_dir / "admin-ui.crt"
    key_path = cert_dir / "admin-ui.key"
    cert_path.write_text(leaf_pem, encoding="utf-8")
    key_path.write_text(leaf_key, encoding="utf-8")
    leaf = x509.load_pem_x509_certificate(leaf_pem.encode())
    expected = fingerprint_sha256(leaf)

    server = _LocalTlsServer(cert_path, key_path)
    try:
        served, err = probe_tls_cert_sha256("127.0.0.1", server.port, timeout=2.0)
        assert err is None, err
        assert served is not None
        outcome, got, detail = poll_served_fingerprint(
            "127.0.0.1", server.port, expected, timeout=3.0
        )
        assert outcome == "match", (got, detail)
    finally:
        server.close()
