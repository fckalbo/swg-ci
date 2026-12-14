"""W2-PF11 (proof attempt 4, K12): a CA activation moves every surface that serves or hands out
the appliance CA, not only the three copies it moved before.

- certs/sidecar-8443.pem (HAProxy's device control plane :8443) is re-issued under the new CA
  with the same names, written in place (same inode: HAProxy mounts that one file and re-reads it
  on a reload), so after confirm it verifies against the new CA and before against the old;
- certs/public (the sidecar's copy: desired-state trust, the Windows bundle's ca.crt) carries the
  new CA;
- the marker certs/.ca-rotate/activated is written, which the host's amastan-ca-activated.path
  turns into the root-side step (re-sign Goblin's certificate, restart the two Goblin containers,
  reload HAProxy);
- no old CA private key stays anywhere under certs/ after confirm (the backup the rollback needs
  is removed once the activation is complete; a kill in between is cleaned at the next start);
- a failure in the tail puts every one of these back (fully old), and asks for the reload too.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "scripts" / "runtime"
sys.path.insert(0, str(RUNTIME))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402

DATA_IP = "10.0.3.15"


def _leaf(pem_8443: Path) -> x509.Certificate:
    text = pem_8443.read_text()
    start = text.index("-----BEGIN CERTIFICATE-----")
    end = text.index("-----END CERTIFICATE-----", start) + len("-----END CERTIFICATE-----")
    return x509.load_pem_x509_certificate(text[start:end].encode())


def _signed_by(cert: x509.Certificate, ca_pem: Path) -> bool:
    ca = load_pem_cert(ca_pem)
    if cert.issuer != ca.subject:
        return False
    try:
        ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    except Exception:
        return False
    return True


def _sans(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return (
        sorted(ext.get_values_for_type(x509.DNSName)),
        sorted(str(ip) for ip in ext.get_values_for_type(x509.IPAddress)),
    )


class Box:
    def __init__(self, base: Path, *, bump: bool = True) -> None:
        self.certs = base / "certs"
        self.certs.mkdir()
        self.crt, self.key = self.certs / "ca.crt", self.certs / "ca.key"
        pem, key = generate_ca_pem(common_name="Old CA", valid_days=30, key_size=2048)
        self.crt.write_text(pem)
        self.key.write_text(key)
        os.chmod(self.key, 0o600)
        leaf, leaf_key = issue_leaf_pem("swg.local", self.crt, self.key, validity_days=30)
        (self.certs / "server.crt").write_text(leaf)
        (self.certs / "server.key").write_text(leaf_key)
        os.chmod(self.certs / "server.key", 0o640)
        chain, k8443 = issue_leaf_pem(
            DATA_IP, self.crt, self.key, dns_sans=["swg-sidecar.local"], ip_sans=[DATA_IP],
            validity_days=365, organization="AI-SWG",
        )
        self.p8443 = self.certs / "sidecar-8443.pem"
        self.p8443.write_text(k8443 + chain)
        os.chmod(self.p8443, 0o644)
        self.public = self.certs / "public"
        self.public.mkdir()
        (self.public / "ca.crt").write_text(pem)
        (self.public / "server.crt").write_text(leaf)
        if bump:
            b = self.certs / "tls-bump"
            b.mkdir()
            (b / "ca.crt").write_text(pem)
            (b / "ca.key").write_text(key)
            os.chmod(b / "ca.key", 0o440)
            os.chmod(b, 0o2750)
        ca_lifecycle.sync_envoy_certs_copy(certs_dir=self.certs, strict=True)
        self.old_key = key.encode()
        self.old_8443 = self.p8443.read_bytes()
        self.inode_8443 = self.p8443.stat().st_ino
        ca_lifecycle.start_ca_rotation(ca_cert=self.crt, ca_key=self.key, body={"common_name": "New CA", "key_size": 2048})
        self.staged = ca_lifecycle.staged_ca_path(self.crt)
        self.new_fp = fingerprint_sha256(load_pem_cert(self.staged))
        self.staged_copy = self.certs.parent / "staged-ca.crt"
        self.staged_copy.write_bytes(self.staged.read_bytes())

    @property
    def marker(self) -> Path:
        return self.certs / ca_lifecycle.STAGE_DIRNAME / "activated"


def test_8443_verifies_against_the_old_ca_before_confirm(tmp_path: Path) -> None:
    box = Box(tmp_path)
    assert _signed_by(_leaf(box.p8443), box.crt)
    assert not _signed_by(_leaf(box.p8443), box.staged_copy)


def test_confirm_reissues_8443_in_place_under_the_new_ca_with_the_same_names(tmp_path: Path) -> None:
    box = Box(tmp_path)
    before = _sans(_leaf(box.p8443))
    ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    leaf = _leaf(box.p8443)
    assert _signed_by(leaf, box.crt), ":8443 leaf is not issued by the live (new) CA"
    assert _signed_by(leaf, box.staged_copy)
    assert _sans(leaf) == before, "the :8443 names changed"
    assert box.p8443.stat().st_ino == box.inode_8443, "written as a new file: HAProxy's file mount would keep the old one"
    assert box.p8443.stat().st_mode & 0o777 == 0o644
    text = box.p8443.read_text()
    assert "PRIVATE KEY" in text and text.count("BEGIN CERTIFICATE") >= 1


def test_confirm_moves_the_public_copy(tmp_path: Path) -> None:
    box = Box(tmp_path)
    ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert fingerprint_sha256(load_pem_cert(box.public / "ca.crt")) == box.new_fp
    assert (box.public / "server.crt").read_bytes() == (box.certs / "server.crt").read_bytes()


def test_confirm_requests_the_root_side_step(tmp_path: Path) -> None:
    box = Box(tmp_path)
    assert not box.marker.exists()
    ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    data = json.loads(box.marker.read_text())
    assert data["fingerprint_sha256"] == box.new_fp
    assert data["event"] == "ca_activated"
    assert box.marker.stat().st_mode & 0o777 == 0o644


def test_no_old_ca_key_anywhere_after_confirm(tmp_path: Path) -> None:
    box = Box(tmp_path)
    ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    leftovers = [
        str(p.relative_to(box.certs))
        for p in box.certs.rglob("*")
        if p.is_file() and not p.is_symlink() and box.old_key.strip() in p.read_bytes()
    ]
    assert leftovers == [], f"the old CA key is still kept in: {leftovers}"


def test_a_kill_after_activated_leaves_no_old_key_after_the_next_start(tmp_path: Path) -> None:
    box = Box(tmp_path)
    ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    # As if the process died between the "activated" state and removing the backup.
    backup = box.certs / ca_lifecycle.STAGE_DIRNAME / "backup"
    backup.mkdir(exist_ok=True)
    (backup / "ca.key").write_bytes(box.old_key)
    ca_lifecycle.recover_interrupted_activation(ca_cert=box.crt, ca_key=box.key)
    assert not (backup / "ca.key").exists()


def test_failure_in_the_tail_puts_8443_and_the_public_copy_back(tmp_path: Path, monkeypatch) -> None:
    box = Box(tmp_path)
    real = ca_lifecycle.sync_envoy_certs_copy
    fired = []

    def boom(**kw):
        out = real(**kw)
        if not fired:  # after the :8443 leaf and the public copy were already new
            fired.append(1)
            raise OSError(28, "No space left on device")
        return out

    monkeypatch.setattr(ca_lifecycle, "sync_envoy_certs_copy", boom)
    with pytest.raises(ca_lifecycle.CaActivationError):
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert box.p8443.read_bytes() == box.old_8443, ":8443 not put back"
    assert box.p8443.stat().st_ino == box.inode_8443
    assert fingerprint_sha256(load_pem_cert(box.public / "ca.crt")) == fingerprint_sha256(load_pem_cert(box.crt))
    assert fingerprint_sha256(load_pem_cert(box.crt)) != box.new_fp
    assert ca_lifecycle.rotation_state(box.crt)["status"] == "pending_confirm"
    # HAProxy may have reloaded in between: the root-side step is asked again.
    assert json.loads(box.marker.read_text())["event"] == "ca_rolled_back"


def test_no_8443_file_no_reissue(tmp_path: Path) -> None:
    # A layout without HAProxy's :8443 file (nothing to re-issue): the activation still completes.
    box = Box(tmp_path)
    box.p8443.unlink()
    meta = ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert meta["status"] == "activated"
    assert not box.p8443.exists()


def test_stack_start_reissue_of_8443_is_written_in_place(tmp_path: Path) -> None:
    """tls-bootstrap --reissue-8443 (stack start, when the file no longer verifies against the
    live CA): same inode, so a running HAProxy sees the new file on its next reload."""
    import subprocess

    box = Box(tmp_path)
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/appliance/stack-prepare/tls-bootstrap.py"), "--certs-dir", str(box.certs),
         "--data-ip", DATA_IP, "--reissue-8443"],
        capture_output=True, text=True, timeout=120,
    )
    assert r.returncode == 0, r.stderr
    assert box.p8443.stat().st_ino == box.inode_8443
    assert box.p8443.read_bytes() != box.old_8443
    assert _signed_by(_leaf(box.p8443), box.crt)
