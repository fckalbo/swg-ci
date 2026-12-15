"""W2-PF3 round 2: a CA activation hands the new CA to the TLS bump, or changes nothing.

On the appliance the certificate manager runs as uid 10004 and the TLS bump as 10003. The bump's
copy lives in certs/tls-bump: the stack start makes it 10004:10003, setgid 2750 (what the manager
writes there gets the bump's group), key 0440. Before this round the folder was 10003's and 0750:
the manager could not write it, the activation raised after the live CA had already been
replaced (half-activated: new CA live, bump and Envoy copies old, no leaf rotation, nothing staged
left to confirm or abort).

These tests run the real activation code on a temporary tree. A folder the manager cannot write is
a real permission refusal (mode 0550) when the tests run without root; as root (no permission
checks) the same refusal is injected at the write. The live test with the real uids is
tests/scripts/test_ca_activation_ownership_live.py.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert  # noqa: E402
from certmgmt.crypto import generate_ca_pem  # noqa: E402


def _fp(path: Path) -> str:
    return fingerprint_sha256(load_pem_cert(path))


def _box(tmp_path: Path, *, bump_mode: int | None = 0o2750) -> tuple[Path, Path, Path]:
    """certs/ as the stack start leaves it: live CA, and (unless None) the bump's copy of it."""
    certs = tmp_path / "certs"
    certs.mkdir()
    pem, key = generate_ca_pem(common_name="Active CA", valid_days=30, key_size=2048)
    ca_crt, ca_key = certs / "ca.crt", certs / "ca.key"
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    os.chmod(ca_key, 0o600)
    bump = certs / "tls-bump"
    if bump_mode is not None:
        bump.mkdir()
        (bump / "ca.crt").write_text(pem)
        (bump / "ca.key").write_text(key)
        os.chmod(bump / "ca.key", 0o440)
        os.chmod(bump / "ca.crt", 0o444)
        os.chmod(bump, bump_mode)
    ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt, ca_key=ca_key, body={"common_name": "Next CA", "key_size": 2048}
    )
    return ca_crt, ca_key, bump


def _leftovers(bump: Path) -> list[str]:
    return sorted(p.name for p in bump.iterdir() if p.name.startswith("."))


def test_activation_puts_the_new_ca_in_the_bump_copy(tmp_path: Path) -> None:
    """Legacy unified rotation: bump receives a copy of the new appliance CA."""
    ca_crt, ca_key, bump = _box(tmp_path)
    old = _fp(bump / "ca.crt")
    meta = ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)
    assert meta["status"] == "activated"
    assert _fp(bump / "ca.crt") == _fp(ca_crt) == meta["fingerprint_sha256"] != old
    assert (bump / "ca.key").read_bytes() == ca_key.read_bytes(), "the bump's key is not the new CA key"
    # The bump reads the key through its group; no other uid reads it.
    assert stat.S_IMODE((bump / "ca.key").stat().st_mode) == 0o440
    assert stat.S_IMODE((bump / "ca.crt").stat().st_mode) == 0o444
    assert (bump / "ca.key").stat().st_gid == bump.stat().st_gid
    assert _leftovers(bump) == [], "staging files left in certs/tls-bump"


def test_amastan_split_rotation_puts_interception_ca_in_the_bump(tmp_path: Path) -> None:
    """W4-CA / Q9: rotating to Amastan Appliance CA stages a distinct interception CA
    into tls-bump (not a copy of the appliance CA)."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    certs = tmp_path / "certs"
    certs.mkdir()
    pem, key = generate_ca_pem(common_name="AI-SWG Pilot CA", valid_days=30, key_size=2048)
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
    os.chmod(bump, 0o2750)
    ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt,
        ca_key=ca_key,
        body={"common_name": "Amastan Appliance CA", "key_size": 2048},
    )
    staged_inter = ca_lifecycle.staged_interception_ca_path(ca_crt)
    assert staged_inter.is_file()
    want_bump_fp = _fp(staged_inter)
    meta = ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)
    assert meta["status"] == "activated"
    assert _fp(ca_crt) == meta["fingerprint_sha256"]
    assert _fp(bump / "ca.crt") == want_bump_fp != _fp(ca_crt)
    bump_cn = (
        x509.load_pem_x509_certificate((bump / "ca.crt").read_bytes())
        .subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0]
        .value
    )
    assert bump_cn == "Amastan Interception CA"
    assert _leftovers(bump) == []


def _refuse_writes_in(monkeypatch, folder: Path) -> None:
    """As root nothing is refused by the kernel: refuse every new file in FOLDER instead."""
    real_open = os.open

    def guarded(path, flags, *a, **kw):
        if Path(path).parent == folder and flags & os.O_CREAT:
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, flags, *a, **kw)

    monkeypatch.setattr(os, "open", guarded)


def test_activation_that_cannot_write_the_bump_copy_changes_nothing(tmp_path: Path, monkeypatch) -> None:
    ca_crt, ca_key, bump = _box(tmp_path, bump_mode=0o2550)
    if os.geteuid() == 0:
        _refuse_writes_in(monkeypatch, bump)
    before_crt, before_key = ca_crt.read_bytes(), ca_key.read_bytes()
    bump_before = (bump / "ca.crt").read_bytes()
    try:
        with pytest.raises(ca_lifecycle.CaActivationError) as err:
            ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)
    finally:
        os.chmod(bump, 0o2750)  # let pytest clean up
    text = str(err.value)
    assert "tls-bump" in text and "not activated" in text, text
    # Nothing half-done: the live CA, the bump's copy and the staged CA are as they were.
    assert ca_crt.read_bytes() == before_crt and ca_key.read_bytes() == before_key
    assert (bump / "ca.crt").read_bytes() == bump_before
    assert ca_lifecycle.rotation_state(ca_crt)["status"] == "pending_confirm"
    assert ca_lifecycle.staged_ca_path(ca_crt).is_file(), "the staged CA is gone: no retry, no abort"
    assert _leftovers(bump) == []


def test_activation_refused_when_the_bump_folder_is_not_shared_with_the_bump(tmp_path: Path) -> None:
    # Without the setgid bit what the manager writes is its own group's: the bump (another uid)
    # could not read the new key and would keep signing with the old CA. Refuse, change nothing.
    ca_crt, ca_key, bump = _box(tmp_path, bump_mode=0o750)
    before = ca_crt.read_bytes()
    with pytest.raises(ca_lifecycle.CaActivationError) as err:
        ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)
    assert "tls-bump" in str(err.value), str(err.value)
    assert ca_crt.read_bytes() == before
    assert ca_lifecycle.rotation_state(ca_crt)["status"] == "pending_confirm"
    assert _leftovers(bump) == []


def test_no_bump_folder_no_bump_copy(tmp_path: Path) -> None:
    # A layout without the TLS bump (the HA lab): nothing to hand over, nothing created.
    ca_crt, ca_key, bump = _box(tmp_path, bump_mode=None)
    meta = ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)
    assert meta["status"] == "activated"
    assert not bump.exists(), "certs/tls-bump created on a box without the TLS bump"


def test_refused_activation_is_an_error_the_console_shows(tmp_path: Path, monkeypatch) -> None:
    """Through the rotator API the console calls: an error body (the sidecar passes any
    non-200 on as 502 with this body, sidecar/app/certificates.py ca_rotate_confirm), no leaf
    rotation, the CA still staged."""
    import json
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    from certmgmt.crypto import issue_leaf_pem
    from certmgmt.http_api import build_handler

    token = "t" * 40
    monkeypatch.setenv("CERT_ROTATOR_API_TOKEN", token)
    monkeypatch.setenv("CERT_EVENTS_FILE", str(tmp_path / ".rotate" / "events.json"))
    ca_crt, ca_key, _bump = _box(tmp_path, bump_mode=0o750)
    ca_lifecycle.abort_ca_rotation(ca_cert=ca_crt)  # the API stages its own
    leaf_pem, _ = issue_leaf_pem("swg.local", ca_crt, ca_key, validity_days=30)
    (ca_crt.parent / "server.crt").write_text(leaf_pem)
    calls: list[object] = []
    handler = build_handler(
        cfg={"ca_cert": ca_crt, "target_cert": ca_crt.parent / "server.crt", "ca_key": ca_key},
        request_leaf_rotate=lambda opts: calls.append(opts) or True,
        heartbeat_ok=lambda: True,
        request_admin_ui_import=lambda c, k: {"ok": True},
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = "http://%s:%d" % httpd.server_address

    def post(path: str, body: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            base + path,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "X-Amastan-Cert-Token": token},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    try:
        before = ca_crt.read_bytes()
        code, _ = post("/v1/certs/ca/rotate/start", {"common_name": "Next CA", "key_size": 2048})
        assert code == 200
        code, body = post("/v1/certs/ca/rotate/confirm", {})
    finally:
        httpd.shutdown()
        httpd.server_close()
    # W2-PF3 round 3: its own status and the operator text, not a generic 500; the folder is
    # named as the operator knows it (certs/tls-bump), no host path of the rotator.
    assert code == 409, (code, body)
    assert body.get("ca_activated") is False, body
    assert "not activated" in body.get("error", "") and "certs/tls-bump" in body["error"], body
    assert str(tmp_path) not in json.dumps(body), body
    assert calls == [], "the leaf was rotated after a refused activation"
    assert ca_crt.read_bytes() == before
    assert ca_lifecycle.rotation_state(ca_crt)["status"] == "pending_confirm"
