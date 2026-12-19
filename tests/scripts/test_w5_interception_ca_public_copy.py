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


def test_stack_prepare_copies_the_certificate_not_the_key():
    lib = (ROOT / "scripts" / "appliance" / "stack-prepare" / "lib-stack-prepare.sh").read_text(encoding="utf-8")
    body = re.search(r"\nprep_public_certs\(\) \{\n(.*?)\n\}\n", lib, re.S)
    assert body, "prep_public_certs not found"
    code = "\n".join(ln for ln in body.group(1).splitlines() if not ln.lstrip().startswith("#"))
    assert 'prep_safe copy "$c" tls-bump/ca.crt public/tls-bump ca.crt "$own" 0444' in code
    assert "ca.key" not in code, "the sidecar's copy must never get a key"
