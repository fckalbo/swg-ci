"""W2-PF11 round 2 (review P2): what the CA activation copies to a place another service reads is
read without following a link and must be what that place is for.

The certificate manager (uid 10004) is the only writer of certs/; if it is compromised it can link
certs/server.crt to certs/ca.key. Before this round the activation then copied the CA private key
into certs/public (mounted into the sidecars as "certificates only") and, through server.key, into
certs/envoy. Now:

- certs/public gets a source only if it is a regular file (never through a link) holding
  certificates and no private key; otherwise the activation fails and is rolled back (fully old);
- certs/envoy: ca.crt/server.crt likewise; server.key must be a private key and never the CA's;
- the TLS bump's copy: the staged CA certificate must be a certificate, its key a private key;
- the :8443 names are read without following a link.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))
sys.path.insert(0, str(Path(__file__).parent))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert  # noqa: E402
from test_certmgmt_ca_activation_followers import Box  # noqa: E402


def _fully_old(box: Box) -> None:
    assert fingerprint_sha256(load_pem_cert(box.crt)) != box.new_fp
    assert ca_lifecycle.rotation_state(box.crt)["status"] == "pending_confirm"
    assert box.p8443.read_bytes() == box.old_8443


def _no_private_key_in(folder: Path) -> list[str]:
    return [p.name for p in folder.iterdir() if p.is_file() and b"PRIVATE KEY" in p.read_bytes()]


@pytest.mark.parametrize("target", ["ca.key", "server.key"])
def test_server_crt_linked_to_a_key_never_reaches_the_public_copy(tmp_path: Path, target: str) -> None:
    box = Box(tmp_path)
    (box.certs / "server.crt").unlink()
    os.symlink(target, box.certs / "server.crt")
    with pytest.raises(ca_lifecycle.CaActivationError) as err:
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert "server.crt" in str(err.value), str(err.value)
    assert _no_private_key_in(box.public) == [], "a private key reached certs/public"
    assert _no_private_key_in(box.certs / "envoy") == ["server.key"]
    _fully_old(box)


def test_server_crt_that_is_a_key_file_is_refused(tmp_path: Path) -> None:
    # Not a link: a regular file whose content is a private key.
    box = Box(tmp_path)
    (box.certs / "server.crt").write_bytes(box.key.read_bytes())
    with pytest.raises(ca_lifecycle.CaActivationError):
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert _no_private_key_in(box.public) == []
    _fully_old(box)


def test_server_key_linked_to_the_ca_key_never_reaches_envoy(tmp_path: Path) -> None:
    box = Box(tmp_path)
    (box.certs / "server.key").unlink()
    os.symlink("ca.key", box.certs / "server.key")
    with pytest.raises(ca_lifecycle.CaActivationError):
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    for name in ("ca.key", ca_lifecycle.STAGE_DIRNAME):
        assert name  # the live key below is the old one again
    envoy_key = (box.certs / "envoy" / "server.key").read_bytes()
    assert envoy_key != box.key.read_bytes() and envoy_key != box.old_key
    _fully_old(box)


def test_8443_link_is_refused_before_anything_changes(tmp_path: Path) -> None:
    box = Box(tmp_path)
    box.p8443.unlink()
    os.symlink("ca.key", box.p8443)
    with pytest.raises(ca_lifecycle.CaActivationError):
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert ca_lifecycle.rotation_state(box.crt)["status"] == "pending_confirm"
    assert fingerprint_sha256(load_pem_cert(box.crt)) != box.new_fp


def test_a_normal_activation_still_publishes_certificates_only(tmp_path: Path) -> None:
    box = Box(tmp_path)
    ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert _no_private_key_in(box.public) == []
    assert sorted(_no_private_key_in(box.certs / "envoy")) == ["server.key"]
    assert fingerprint_sha256(load_pem_cert(box.public / "ca.crt")) == box.new_fp


# ---------- review P3: the old CA key that cannot be removed is an error the console shows ----------


def test_old_key_that_cannot_be_removed_is_reported_and_retried(tmp_path: Path, monkeypatch) -> None:
    box = Box(tmp_path)
    backup_key = box.certs / ca_lifecycle.STAGE_DIRNAME / "backup" / "ca.key"
    real_unlink = Path.unlink

    def refuse(self, missing_ok=False):
        # Only the removal after the activation (the backup step also replaces this file).
        if self == backup_key and ca_lifecycle.rotation_state(box.crt)["status"] == "activated":
            raise PermissionError(13, "Permission denied")
        return real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", refuse)
    meta = ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert meta["status"] == "activated"
    assert meta["old_key_removed"] is False
    assert "old CA key" in meta["old_key_error"] and "Permission denied" in meta["old_key_error"]
    assert backup_key.exists()
    monkeypatch.undo()
    ca_lifecycle.recover_interrupted_activation(ca_cert=box.crt, ca_key=box.key)
    assert not backup_key.exists(), "the next start did not retry the removal"


def test_the_api_reports_the_kept_old_key(tmp_path: Path, monkeypatch) -> None:
    import json
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    from certmgmt.http_api import build_handler

    token = "t" * 40
    monkeypatch.setenv("CERT_ROTATOR_API_TOKEN", token)
    monkeypatch.setenv("CERT_EVENTS_FILE", str(tmp_path / "events.json"))
    box = Box(tmp_path)
    monkeypatch.setattr(ca_lifecycle, "_forget_old_key", lambda stage: "old CA key not removed: Permission denied")
    handler = build_handler(
        cfg={"ca_cert": box.crt, "target_cert": box.certs / "server.crt", "ca_key": box.key},
        request_leaf_rotate=lambda opts: True,
        heartbeat_ok=lambda: True,
        request_admin_ui_import=lambda c, k: {"ok": True},
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    req = urllib.request.Request(
        "http://%s:%d/v1/certs/ca/rotate/confirm" % httpd.server_address, data=b"{}",
        headers={"Content-Type": "application/json", "X-Amastan-Cert-Token": token}, method="POST",
    )
    try:
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                code, body = r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            code, body = e.code, json.loads(e.read())
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert code != 200, body
    assert body["status"] == "activated_old_key_kept" and body["ca_activated"] is True, body
    assert "old CA key" in body["message"], body
