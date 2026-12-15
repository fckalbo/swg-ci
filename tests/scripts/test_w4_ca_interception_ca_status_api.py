"""W4-CA round 6: GET /v1/certs/status exposes interception_ca for Certificates.

Fake certs root only — three states (missing / legacy_shared / split). Legacy shared
pairs must never be reported as split (mutation: force split → this test fails).
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.crypto import (  # noqa: E402
    APPLIANCE_CA_CN,
    INTERCEPTION_CA_CN,
    generate_ca_pem,
    issue_leaf_pem,
)
from certmgmt.http_api import build_handler  # noqa: E402

API_TOKEN_ENV = "CERT_ROTATOR_API_TOKEN"
TOKEN_HEADER = "X-Amastan-Cert-Token"
GOOD = "t" * 40
LEGACY_MSG = (
    "Interception CA shared with appliance CA (legacy) — split through the CA transition"
)


def _start(cfg: dict, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(API_TOKEN_ENV, GOOD)
    monkeypatch.setenv("CERT_EVENTS_FILE", str(cfg["ca_cert"].parent / ".rotate" / "events.json"))
    handler = build_handler(
        cfg=cfg,
        request_leaf_rotate=lambda opts: True,
        heartbeat_ok=lambda: True,
        request_admin_ui_import=lambda c, k: {"ok": True},
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    host, port = httpd.server_address
    return httpd, f"http://{host}:{port}"


def _get_status(base: str) -> dict:
    req = urllib.request.Request(
        base + "/v1/certs/status",
        headers={TOKEN_HEADER: GOOD},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status == 200
        return json.loads(r.read().decode())


def _write_pair(dir_path: Path, crt: str, key: str) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)
    (dir_path / "ca.crt").write_text(crt, encoding="utf-8")
    (dir_path / "ca.key").write_text(key, encoding="utf-8")
    (dir_path / "ca.key").chmod(0o600)


def _appliance_cfg(tmp_path: Path) -> dict:
    certs = tmp_path / "certs"
    certs.mkdir()
    ca_pem, ca_key = generate_ca_pem(APPLIANCE_CA_CN, key_size=2048, valid_days=30)
    (certs / "ca.crt").write_text(ca_pem, encoding="utf-8")
    (certs / "ca.key").write_text(ca_key, encoding="utf-8")
    (certs / "ca.key").chmod(0o600)
    leaf, _ = issue_leaf_pem(
        "swg.local", certs / "ca.crt", certs / "ca.key", validity_days=30
    )
    (certs / "server.crt").write_text(leaf, encoding="utf-8")
    return {
        "ca_cert": certs / "ca.crt",
        "ca_key": certs / "ca.key",
        "target_cert": certs / "server.crt",
    }


def test_status_interception_ca_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _appliance_cfg(tmp_path)
    httpd, base = _start(cfg, monkeypatch)
    try:
        body = _get_status(base)
        inter = body["interception_ca"]
        assert inter["state"] == "missing"
        assert inter.get("split") is False
        assert inter.get("legacy_shared") is False
        assert "message" in inter and inter["message"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_status_interception_ca_legacy_shared_never_split(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same public key in tls-bump → legacy_shared. Mutation: force split → fails here."""
    cfg = _appliance_cfg(tmp_path)
    certs = cfg["ca_cert"].parent
    pem = (certs / "ca.crt").read_text(encoding="utf-8")
    key = (certs / "ca.key").read_text(encoding="utf-8")
    _write_pair(certs / "tls-bump", pem, key)

    httpd, base = _start(cfg, monkeypatch)
    try:
        body = _get_status(base)
        inter = body["interception_ca"]
        assert inter["state"] == "legacy_shared"
        assert inter["state"] != "split"
        assert inter.get("split") is False
        assert inter.get("legacy_shared") is True
        assert inter["message"] == LEGACY_MSG
        assert inter.get("subject_cn")
        assert inter.get("not_after")
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_status_interception_ca_split(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _appliance_cfg(tmp_path)
    certs = cfg["ca_cert"].parent
    ipem, ikey = generate_ca_pem(INTERCEPTION_CA_CN, key_size=2048, valid_days=40)
    _write_pair(certs / "tls-bump", ipem, ikey)

    httpd, base = _start(cfg, monkeypatch)
    try:
        body = _get_status(base)
        inter = body["interception_ca"]
        assert inter["state"] == "split"
        assert inter.get("split") is True
        assert inter.get("legacy_shared") is False
        assert inter.get("subject_cn") == INTERCEPTION_CA_CN
        assert inter.get("not_after")
        assert "message" in inter and INTERCEPTION_CA_CN in inter["message"]
    finally:
        httpd.shutdown()
        httpd.server_close()
