"""W2-PF11 round 3 (re-review P2): confirm must not write through a planted destination link.

certs/ is the certificate manager's. A link at a write target (promote, backup, public/.sync.*,
envoy stage, :8443, …) must be refused with UnsafeSourceError before anything changes: no byte
outside its intended place, and the box left fully old. Writes go via _write_new (O_EXCL|O_NOFOLLOW)
then rename; sidecar-8443.pem stays in-place but still refuses a link.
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


def _outside_intended(box: Box, bait: Path) -> list[str]:
    """Paths under certs/ that gained private-key bytes they should never hold, or bait that grew."""
    bad: list[str] = []
    if bait.is_file() and not bait.is_symlink() and bait.stat().st_size > 0:
        bad.append(str(bait.relative_to(box.certs)))
    for folder in (box.public, box.certs / "envoy"):
        for p in folder.rglob("*"):
            if not p.is_file() or p.is_symlink():
                continue
            # envoy/server.key is supposed to be a leaf key (old); anything else with a key is bad
            if p == box.certs / "envoy" / "server.key":
                continue
            data = p.read_bytes()
            if b"PRIVATE KEY" in data or b"BEGIN RSA PRIVATE KEY" in data:
                bad.append(str(p.relative_to(box.certs)))
    return bad


def _plant(link: Path, bait: Path) -> None:
    bait.parent.mkdir(parents=True, exist_ok=True)
    if not bait.exists():
        bait.write_bytes(b"")
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.exists() or link.is_symlink():
        link.unlink()
    os.symlink(os.path.relpath(bait, start=link.parent), link)


# Each confirm write target under certs/ (re-review: promote was the open P2; the rest must match).
def _destinations(box: Box) -> list[tuple[str, Path]]:
    stage = box.certs / ca_lifecycle.STAGE_DIRNAME
    bump = box.certs / "tls-bump"
    public = box.public
    envoy = box.certs / "envoy"
    return [
        ("promote-key", stage / "ca.key.promote"),
        ("promote-crt", stage / "ca.crt.promote"),
        ("backup-ca-key", stage / "backup" / "ca.key"),
        ("backup-ca-crt", stage / "backup" / "ca.crt"),
        ("backup-8443", stage / "backup" / ca_lifecycle.SIDECAR_8443),
        ("bump-sync-key", bump / ".sync.ca.key"),
        ("bump-sync-crt", bump / ".sync.ca.crt"),
        ("bump-live-key", bump / "ca.key"),
        ("bump-live-crt", bump / "ca.crt"),
        ("public-sync-ca", public / ".sync.ca.crt"),
        ("public-sync-server", public / ".sync.server.crt"),
        ("public-ca", public / "ca.crt"),
        ("public-server", public / "server.crt"),
        ("envoy-sync-key", envoy / ".sync.server.key"),
        ("envoy-sync-crt", envoy / ".sync.server.crt"),
        ("envoy-sync-ca", envoy / ".sync.ca.crt"),
        ("envoy-live-key", envoy / "server.key"),
        ("envoy-live-crt", envoy / "server.crt"),
        ("envoy-live-ca", envoy / "ca.crt"),
        ("sidecar-8443", box.p8443),
        ("live-ca-crt", box.crt),
        ("live-ca-key", box.key),
        ("state-json", stage / "state.json"),
        ("activated-marker", stage / ca_lifecycle.ACTIVATION_MARKER),
    ]


@pytest.mark.parametrize("label", [
    "promote-key",
    "promote-crt",
    "backup-ca-key",
    "backup-ca-crt",
    "backup-8443",
    "bump-sync-key",
    "bump-sync-crt",
    "bump-live-key",
    "bump-live-crt",
    "public-sync-ca",
    "public-sync-server",
    "public-ca",
    "public-server",
    "envoy-sync-key",
    "envoy-sync-crt",
    "envoy-sync-ca",
    "envoy-live-key",
    "envoy-live-crt",
    "envoy-live-ca",
    "sidecar-8443",
    "live-ca-crt",
    "live-ca-key",
    "state-json",
    "activated-marker",
])
def test_destination_link_refused_box_fully_old_no_bytes_outside(tmp_path: Path, label: str) -> None:
    box = Box(tmp_path)
    dest = dict(_destinations(box))[label]
    bait = box.public / f"stolen-{label}.key"
    # Live CA / leaf paths already exist as regular files: replace with a link to the bait.
    if dest.exists() or dest.is_symlink():
        dest.unlink()
    _plant(dest, bait)
    before_bait = bait.read_bytes() if bait.exists() else b""
    with pytest.raises(ca_lifecycle.UnsafeSourceError) as err:
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert "link" in str(err.value).lower() or "refused" in str(err.value).lower(), str(err.value)
    after_bait = bait.read_bytes() if bait.exists() and not bait.is_symlink() else before_bait
    assert after_bait == before_bait, f"bait {bait} was written through the destination link"
    assert _outside_intended(box, bait) == [], _outside_intended(box, bait)
    # Live CA must still be the old one; staged material kept. When the planted link is the
    # live pair, :8443, or state.json itself, rotation_state cannot read a real pending record.
    assert fingerprint_sha256(load_pem_cert(box.certs / ca_lifecycle.STAGE_DIRNAME / "ca.crt.new")) == box.new_fp
    if label not in ("live-ca-crt", "live-ca-key", "sidecar-8443", "state-json"):
        _fully_old(box)
    elif label == "sidecar-8443":
        assert ca_lifecycle.rotation_state(box.crt)["status"] == "pending_confirm"
    elif label != "state-json":
        assert ca_lifecycle.rotation_state(box.crt)["status"] == "pending_confirm"


def test_promote_key_link_into_public_never_receives_staged_ca_key(tmp_path: Path) -> None:
    """The re-review PoC: .ca-rotate/ca.key.promote → public/stolen.key."""
    box = Box(tmp_path)
    stage = box.certs / ca_lifecycle.STAGE_DIRNAME
    stolen = box.public / "stolen.key"
    stolen.write_bytes(b"")
    promote = stage / "ca.key.promote"
    os.symlink(os.path.relpath(stolen, start=promote.parent), promote)
    staged_key = (stage / "ca.key.new").read_bytes()
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert stolen.read_bytes() != staged_key
    assert b"PRIVATE KEY" not in stolen.read_bytes() and b"BEGIN RSA PRIVATE KEY" not in stolen.read_bytes()
    assert stolen.read_bytes() == b""
    _fully_old(box)


def test_write_in_place_refuses_8443_link(tmp_path: Path) -> None:
    box = Box(tmp_path)
    bait = box.public / "stolen-8443.pem"
    bait.write_bytes(b"")
    box.p8443.unlink()
    os.symlink(os.path.relpath(bait, start=box.p8443.parent), box.p8443)
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle._write_in_place(box.p8443, b"new-pem-bytes")
    assert bait.read_bytes() == b""
