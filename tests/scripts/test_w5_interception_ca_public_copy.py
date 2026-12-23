"""W5 WIN11 sitting: enrolled PCs were never given the interception (TLS bump) CA.

The sidecar reads the live interception CA from /certs/tls-bump/ca.crt, but every layout mounts
only certs/public at /certs (certificates only, no key). certs/public held ca.crt and server.crt,
so /pilot/* never carried interception_ca_pem and a split-CA box's HTTPS inspection was
untrusted on every PC. The certificate manager's public copy (activation, rollback) and the stack
prepare (every start) now also write certs/public/tls-bump/ca.crt: the certificate, never the key.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.crypto import generate_ca_pem  # noqa: E402


def _pem(cn: str) -> tuple[bytes, bytes]:
    pem, key = generate_ca_pem(common_name=cn, valid_days=30, key_size=2048)
    as_bytes = lambda v: v.encode() if isinstance(v, str) else v  # noqa: E731
    return as_bytes(pem), as_bytes(key)


@pytest.fixture(scope="module")
def cas() -> dict[str, bytes]:
    app_crt, app_key = _pem("Amastan Appliance CA")
    bump_crt, bump_key = _pem("Amastan Interception CA")
    bump2_crt, _ = _pem("Amastan Interception CA")
    return {"app": app_crt, "app_key": app_key, "bump": bump_crt, "bump_key": bump_key, "bump2": bump2_crt}


def _box(tmp_path: Path, cas: dict[str, bytes], *, bump: bool = True) -> Path:
    certs = tmp_path / "certs"
    (certs / "public").mkdir(parents=True)
    (certs / "ca.crt").write_bytes(cas["app"])
    (certs / "ca.key").write_bytes(cas["app_key"])
    if bump:
        (certs / "tls-bump").mkdir()
        (certs / "tls-bump" / "ca.crt").write_bytes(cas["bump"])
        (certs / "tls-bump" / "ca.key").write_bytes(cas["bump_key"])
    return certs


def test_public_copy_carries_the_interception_ca_certificate_only(tmp_path, cas):
    certs = _box(tmp_path, cas)
    assert ca_lifecycle.sync_public_copy(certs_dir=certs) is True

    out = certs / "public" / "tls-bump" / "ca.crt"
    assert out.read_bytes() == cas["bump"]
    assert stat.S_IMODE(out.stat().st_mode) == 0o444
    assert stat.S_IMODE(out.parent.stat().st_mode) == 0o755
    assert sorted(p.name for p in out.parent.iterdir()) == ["ca.crt"], "only the certificate, never the key"
    for p in (certs / "public").rglob("*"):
        if p.is_file():
            assert b"PRIVATE KEY" not in p.read_bytes(), f"key material in the sidecar's copy: {p}"
    assert (certs / "public" / "ca.crt").read_bytes() == cas["app"]


def test_rotated_interception_ca_replaces_the_public_copy(tmp_path, cas):
    certs = _box(tmp_path, cas)
    ca_lifecycle.sync_public_copy(certs_dir=certs)
    (certs / "tls-bump" / "ca.crt").write_bytes(cas["bump2"])
    ca_lifecycle.sync_public_copy(certs_dir=certs)
    assert (certs / "public" / "tls-bump" / "ca.crt").read_bytes() == cas["bump2"]


def test_no_live_interception_ca_leaves_no_old_one_behind(tmp_path, cas):
    certs = _box(tmp_path, cas)
    ca_lifecycle.sync_public_copy(certs_dir=certs)
    (certs / "tls-bump" / "ca.crt").unlink()
    ca_lifecycle.sync_public_copy(certs_dir=certs)
    assert not (certs / "public" / "tls-bump" / "ca.crt").exists()


def test_box_without_tls_bump_still_syncs_and_makes_no_folder(tmp_path, cas):
    certs = _box(tmp_path, cas, bump=False)
    assert ca_lifecycle.sync_public_copy(certs_dir=certs) is True
    assert (certs / "public" / "ca.crt").read_bytes() == cas["app"]
    assert not (certs / "public" / "tls-bump").exists()


def _snapshot(d: Path) -> dict[str, bytes]:
    return {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file() and not p.is_symlink()}


def test_key_in_the_bump_certificate_is_refused_before_any_write(tmp_path, cas):
    certs = _box(tmp_path, cas)
    (certs / "public" / "ca.crt").write_bytes(b"old")
    (certs / "tls-bump" / "ca.crt").write_bytes(cas["bump"] + cas["bump_key"])
    before = _snapshot(certs / "public")
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle.sync_public_copy(certs_dir=certs)
    assert _snapshot(certs / "public") == before


def test_linked_tls_bump_folder_is_refused_before_any_write(tmp_path, cas):
    certs = _box(tmp_path, cas, bump=False)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "ca.crt").write_bytes(cas["bump"])
    os.symlink(elsewhere, certs / "tls-bump")
    (certs / "public" / "ca.crt").write_bytes(b"old")
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle.sync_public_copy(certs_dir=certs)
    assert (certs / "public" / "ca.crt").read_bytes() == b"old"
    assert not (certs / "public" / "tls-bump").exists()


def test_linked_bump_certificate_is_refused(tmp_path, cas):
    certs = _box(tmp_path, cas)
    (certs / "tls-bump" / "ca.crt").unlink()
    os.symlink(certs / "ca.key", certs / "tls-bump" / "ca.crt")
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle.sync_public_copy(certs_dir=certs)
    assert not (certs / "public" / "tls-bump").exists()


def test_planted_link_at_the_public_destination_is_refused(tmp_path, cas):
    certs = _box(tmp_path, cas)
    victim = tmp_path / "victim"
    victim.mkdir()
    os.symlink(victim, certs / "public" / "tls-bump")
    (certs / "public" / "ca.crt").write_bytes(b"old")
    with pytest.raises(ca_lifecycle.UnsafeSourceError):
        ca_lifecycle.sync_public_copy(certs_dir=certs)
    assert list(victim.iterdir()) == []
    assert (certs / "public" / "ca.crt").read_bytes() == b"old"


# The bug was a path/mount mismatch, invisible to tests that mock the sidecar's reader. Pin both
# ends: every sidecar service mounts certs/public at /certs, and the sidecar reads the
# interception CA at <certs>/tls-bump/ca.crt, which is where the public copy now puts it.
_LAYOUTS = [
    "compose/community/appliance-services.yml",
    "docker-compose.lab-appliance.yml",
]


class _ComposeLoader(yaml.SafeLoader):
    """Compose merge tags (!override, !reset) read as their plain value."""


def _compose_tag(loader, _suffix, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _compose_tag)


@pytest.mark.parametrize("rel", _LAYOUTS)
def test_every_sidecar_sees_certs_public_at_certs(rel):
    doc = yaml.load((ROOT / rel).read_text(encoding="utf-8"), Loader=_ComposeLoader)  # noqa: S506
    found = []
    for name, svc in (doc.get("services") or {}).items():
        for vol in svc.get("volumes") or []:
            if isinstance(vol, str) and vol.split(":")[1:2] == ["/certs"] and name.startswith("sidecar"):
                found.append((name, vol))
    assert found, f"no sidecar /certs mount in {rel}"
    for name, vol in found:
        assert vol.split(":")[0] == "./certs/public", f"{rel} {name}: {vol}"


def test_sidecar_reads_the_interception_ca_where_the_public_copy_puts_it():
    src = (ROOT / "sidecar" / "app" / "certificates.py").read_text(encoding="utf-8")
    m = re.search(r"def _interception_ca_path\(\) -> Path:.*?return (.+?)\n", src, re.S)
    assert m, "sidecar _interception_ca_path not found"
    assert m.group(1).strip() == f'_certs_dir() / "{ca_lifecycle.PUBLIC_BUMP_DIRNAME}" / "ca.crt"'


# --- stack start (root, prep_public_certs via safe-owner.py), run for real on a temp box -------

_PREP = """
set -u
ROOT=$1
log() { printf 'LOG %s\\n' "$*" >&2; }
die() { printf 'DIE %s\\n' "$*" >&2; exit 1; }
source "$2/lib-stack-prepare.sh"
prep_public_certs
"""


def _prep(certs: Path) -> subprocess.CompletedProcess:
    # The helpers where an appliance has them, under the stack root (ruling W9-1 GATE-EXEC:
    # AMASTAN_STACK_PREPARE_DIR is test-gated; the library uses the fixed place).
    helpers = certs.parent / "scripts/appliance/stack-prepare"
    if not helpers.is_symlink():
        helpers.parent.mkdir(parents=True, exist_ok=True)
        helpers.symlink_to(ROOT / "scripts/appliance/stack-prepare")
    env = {k: v for k, v in os.environ.items() if k != "AMASTAN_STACK_PREPARE_DIR"}
    env.pop("CERT_ROTATOR_UID", None)
    return subprocess.run(
        ["bash", "-c", _PREP, "bash", str(certs.parent), str(ROOT / "scripts/appliance/stack-prepare")],
        capture_output=True, text=True, env=env, timeout=60, check=False,
    )


def _prep_box(tmp_path: Path, cas: dict[str, bytes]) -> Path:
    certs = _box(tmp_path, cas)
    (certs / "server.crt").write_bytes(cas["app"])
    return certs


def test_stack_start_copies_the_interception_certificate(tmp_path, cas):
    certs = _prep_box(tmp_path, cas)
    r = _prep(certs)
    assert r.returncode == 0, r.stderr
    out = certs / "public" / "tls-bump" / "ca.crt"
    assert out.read_bytes() == cas["bump"]
    assert stat.S_IMODE(out.stat().st_mode) == 0o444
    assert sorted(p.name for p in out.parent.iterdir()) == ["ca.crt"]


@pytest.mark.parametrize("src", ["tls-bump/ca.crt", "ca.crt", "server.crt"])
def test_stack_start_refuses_a_key_in_any_public_source(tmp_path, cas, src):
    """Review P1: the root copy wrote raw bytes; a key appended to a certificate file reached the
    world-readable sidecar mount. Now refused before the destination is touched."""
    certs = _prep_box(tmp_path, cas)
    before = _prep(certs)
    assert before.returncode == 0, before.stderr
    snap = _snapshot(certs / "public")
    tainted = certs / src
    tainted.write_bytes(tainted.read_bytes() + cas["bump_key"])
    r = _prep(certs)
    assert r.returncode != 0, "a key in a public source must stop the start"
    assert "only certificates" in r.stderr
    assert _snapshot(certs / "public") == snap
    for p in (certs / "public").rglob("*"):
        if p.is_file():
            assert b"PRIVATE KEY" not in p.read_bytes()


def test_stack_start_refuses_lowercase_or_other_objects(tmp_path, cas):
    certs = _prep_box(tmp_path, cas)
    (certs / "tls-bump" / "ca.crt").write_bytes(cas["bump"] + b"\n-----begin private key-----\nAAAA\n-----end private key-----\n")
    r = _prep(certs)
    assert r.returncode != 0
    assert not (certs / "public" / "tls-bump" / "ca.crt").exists()


def test_stack_start_removes_a_stale_interception_copy(tmp_path, cas):
    """Review P2: with no live interception CA the start left the old public copy for the sidecar."""
    certs = _prep_box(tmp_path, cas)
    assert _prep(certs).returncode == 0
    assert (certs / "public" / "tls-bump" / "ca.crt").exists()
    (certs / "tls-bump" / "ca.crt").unlink()
    r = _prep(certs)
    assert r.returncode == 0, r.stderr
    assert not (certs / "public" / "tls-bump" / "ca.crt").exists()
    assert (certs / "public" / "ca.crt").read_bytes() == cas["app"]


def test_stack_start_refuses_a_linked_public_interception_folder(tmp_path, cas):
    certs = _prep_box(tmp_path, cas)
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "ca.crt").write_bytes(b"keep me")
    os.symlink(victim, certs / "public" / "tls-bump")
    r = _prep(certs)
    assert r.returncode != 0
    assert (victim / "ca.crt").read_bytes() == b"keep me"
    (certs / "tls-bump" / "ca.crt").unlink()  # the remove path must not follow it either
    r = _prep(certs)
    assert r.returncode != 0
    assert (victim / "ca.crt").read_bytes() == b"keep me"


def test_safe_owner_names_a_content_refusal_for_what_it_is(tmp_path, cas):
    """A key in a public source is exit 4 with its own message, not the link/special-file one (3)."""
    certs = _prep_box(tmp_path, cas)
    (certs / "server.crt").write_bytes(cas["app"] + cas["bump_key"])
    r = subprocess.run(
        [sys.executable, "-I", str(ROOT / "scripts/appliance/stack-prepare/safe-owner.py"),
         "copy-certs", str(certs), "server.crt", "public", "server.crt", "-", "0444"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert r.returncode == 4, (r.returncode, r.stderr)
    assert "only certificates" in r.stderr and "link" not in r.stderr
    assert not (certs / "public" / "server.crt").exists()
    r = _prep(certs)
    assert r.returncode != 0
    assert "cannot copy the server certificate" in r.stderr and "link or special file" not in r.stderr
