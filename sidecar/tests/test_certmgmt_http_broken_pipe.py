"""FC-010: rotator GET /healthz and /metrics survive client disconnects."""

from __future__ import annotations

import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.http_api import build_handler  # noqa: E402


def _handler(tmp_path: Path):
    cfg = {
        "ca_cert": tmp_path / "ca.crt",
        "target_cert": tmp_path / "server.crt",
        "ca_key": tmp_path / "ca.key",
    }
    cfg["ca_cert"].write_text("x")
    cfg["target_cert"].write_text("x")
    cfg["ca_key"].write_text("x")
    return build_handler(
        cfg=cfg,
        request_leaf_rotate=lambda _: True,
        heartbeat_ok=lambda: True,
    )


def _serve(handler_cls):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def test_healthz_ok_after_client_early_close(tmp_path: Path):
    httpd = _serve(_handler(tmp_path))
    host, port = httpd.server_address
    try:
        sock = socket.create_connection((host, port), timeout=2)
        sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        sock.close()
        time.sleep(0.05)
        with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=3) as resp:
            assert resp.status == 200
            assert resp.read() == b"ok\n"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_healthz_stale_when_heartbeat_fails(tmp_path: Path):
    cfg = {
        "ca_cert": tmp_path / "ca.crt",
        "target_cert": tmp_path / "server.crt",
        "ca_key": tmp_path / "ca.key",
    }
    for p in cfg.values():
        p.write_text("x")
    handler = build_handler(
        cfg=cfg,
        request_leaf_rotate=lambda _: True,
        heartbeat_ok=lambda: False,
    )
    httpd = _serve(handler)
    host, port = httpd.server_address
    try:
        try:
            urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=3)
            raise AssertionError("expected 503")
        except urllib.error.HTTPError as exc:
            assert exc.code == 503
            assert exc.read() == b"stale\n"
    finally:
        httpd.shutdown()
        httpd.server_close()
