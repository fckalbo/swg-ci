"""W4-CA round 8: legacy tls-bump/ unreadable by the certificate manager must not escape.

Pre-W2-PF3 layout: certs/tls-bump owned by the bump (0750). The rotator (uid 10004) cannot
read or write it. Confirm must raise CaActivationError (tls-bump + "not activated"), change
nothing, and keep pending_confirm + staged CA. Status must report state unreadable — never a
raw PermissionError / HTTP 500.

This unit test uses chmod 000 on tls-bump/ (same probe failure as the live ownership test).
"""

from __future__ import annotations

import json
import os
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402
from certmgmt.http_api import build_handler  # noqa: E402

UNREADABLE_MSG = (
    "Interception CA unreadable by the certificate manager — fix folder owner"
)


def _legacy_box(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Live CA + tls-bump copy (legacy shared), staged Next CA, bump made unreadable."""
    certs = tmp_path / "certs"
    certs.mkdir()
    pem, key = generate_ca_pem(common_name="Active CA", valid_days=30, key_size=2048)
    ca_crt, ca_key = certs / "ca.crt", certs / "ca.key"
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    os.chmod(ca_key, 0o600)
    bump = certs / "tls-bump"
    bump.mkdir()
    (bump / "ca.crt").write_text(pem)
    (bump / "ca.key").write_text(key)
    os.chmod(bump / "ca.key", 0o440)
    os.chmod(bump / "ca.crt", 0o444)
    os.chmod(bump, 0o750)
    for name in ("envoy", "public"):
        (certs / name).mkdir()
    ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt, ca_key=ca_key, body={"common_name": "Next CA", "key_size": 2048}
    )
    os.chmod(bump, 0o000)
    return ca_crt, ca_key, bump


def test_confirm_unreadable_tls_bump_raises_ca_activation_error_and_changes_nothing(
    tmp_path: Path,
) -> None:
    ca_crt, ca_key, bump = _legacy_box(tmp_path)
    before_crt, before_key = ca_crt.read_bytes(), ca_key.read_bytes()
    try:
        with pytest.raises(ca_lifecycle.CaActivationError) as err:
            ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)
        text = str(err.value)
        assert type(err.value).__name__ == "CaActivationError"
        assert "tls-bump" in text and "not activated" in text, text
        assert ca_crt.read_bytes() == before_crt and ca_key.read_bytes() == before_key
        assert ca_lifecycle.rotation_state(ca_crt)["status"] == "pending_confirm"
        assert ca_lifecycle.staged_ca_path(ca_crt).is_file()
    finally:
        os.chmod(bump, 0o750)
    # Bump copy unchanged (readable again for the assertion).
    assert (bump / "ca.crt").read_bytes() == before_crt


def test_interception_ca_status_unreadable_folder(tmp_path: Path) -> None:
    certs = tmp_path / "certs"
    certs.mkdir()
    pem, key = generate_ca_pem(common_name="Active CA", valid_days=30, key_size=2048)
    (certs / "ca.crt").write_text(pem)
    (certs / "ca.key").write_text(key)
    bump = certs / "tls-bump"
    bump.mkdir()
    (bump / "ca.crt").write_text(pem)
    (bump / "ca.key").write_text(key)
    os.chmod(bump, 0o000)
    try:
        status = ca_lifecycle.interception_ca_status(certs)
    finally:
        os.chmod(bump, 0o750)
    assert status["state"] == "unreadable"
    assert status["message"] == UNREADABLE_MSG
    assert status.get("split") is False
    assert status.get("legacy_shared") is False


def test_status_api_unreadable_tls_bump_does_not_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "t" * 40
    monkeypatch.setenv("CERT_ROTATOR_API_TOKEN", token)
    monkeypatch.setenv("CERT_EVENTS_FILE", str(tmp_path / ".rotate" / "events.json"))
    certs = tmp_path / "certs"
    certs.mkdir()
    pem, key = generate_ca_pem(common_name="Active CA", valid_days=30, key_size=2048)
    ca_crt, ca_key = certs / "ca.crt", certs / "ca.key"
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    os.chmod(ca_key, 0o600)
    leaf, _ = issue_leaf_pem("swg.local", ca_crt, ca_key, validity_days=30)
    (certs / "server.crt").write_text(leaf)
    bump = certs / "tls-bump"
    bump.mkdir()
    (bump / "ca.crt").write_text(pem)
    (bump / "ca.key").write_text(key)
    os.chmod(bump, 0o000)

    handler = build_handler(
        cfg={"ca_cert": ca_crt, "ca_key": ca_key, "target_cert": certs / "server.crt"},
        request_leaf_rotate=lambda opts: True,
        heartbeat_ok=lambda: True,
        request_admin_ui_import=lambda c, k: {"ok": True},
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = "http://%s:%d" % httpd.server_address
    try:
        req = urllib.request.Request(
            base + "/v1/certs/status",
            headers={"X-Amastan-Cert-Token": token},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200
            body = json.loads(r.read().decode())
        inter = body["interception_ca"]
        assert inter["state"] == "unreadable"
        assert inter["message"] == UNREADABLE_MSG
    except urllib.error.HTTPError as e:
        pytest.fail(f"status API must not 500 on unreadable tls-bump: {e.code} {e.read()}")
    finally:
        httpd.shutdown()
        httpd.server_close()
        os.chmod(bump, 0o750)
