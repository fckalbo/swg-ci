"""W4-CA round 7 P2: empty tls-bump/ on an existing appliance CA must restore legacy shared.

CTO ruling (bc-e24e1000): mint Interception CA ONLY in the same boot that mints the
appliance CA. If certs/ca.* already exist and tls-bump/ has no pair: do NOT mint a new
Interception CA (that would break enrolled PCs); restore the shared appliance CA copy
through prep_safe (pre-W4 behaviour) and surface legacy_shared status.

Mutation: re-enable minting on an existing appliance CA + empty bump → this suite fails.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
TLS_BOOTSTRAP = ROOT / "scripts/appliance/stack-prepare/tls-bootstrap.py"
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.crypto import APPLIANCE_CA_CN, INTERCEPTION_CA_CN, generate_ca_pem, issue_leaf_pem  # noqa: E402

# Shared harness pieces with test_w4_ca_interception_split_on_box.py
from test_w4_ca_interception_split_on_box import (  # noqa: E402
    BUMP_GID,
    MANAGER_UID,
    _owner_log,
    _run_tls_prep,
    _spki,
    _stack_harness,
)

RESTORE_LOG = (
    "Interception CA missing — restored the shared appliance CA (legacy); "
    "split through the CA transition"
)


def _cn(path: Path) -> str:
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def _seed_existing_appliance(certs: Path) -> tuple[str, str]:
    """Write an existing appliance CA + leaves so prep_tls early-returns (upgrade path)."""
    pem, key = generate_ca_pem(common_name=APPLIANCE_CA_CN, valid_days=30, key_size=2048)
    (certs / "ca.crt").write_text(pem, encoding="utf-8")
    (certs / "ca.key").write_text(key, encoding="utf-8")
    os.chmod(certs / "ca.key", 0o600)
    leaf, leaf_key = issue_leaf_pem(
        "10.0.3.15",
        certs / "ca.crt",
        certs / "ca.key",
        dns_sans=["swg.local"],
        ip_sans=["10.0.3.15"],
        validity_days=30,
    )
    (certs / "server.crt").write_text(leaf, encoding="utf-8")
    (certs / "server.key").write_text(leaf_key, encoding="utf-8")
    (certs / "sidecar-8443.pem").write_text(leaf_key + leaf, encoding="utf-8")
    return pem, key


def test_existing_appliance_empty_bump_restores_legacy_shared(tmp_path: Path):
    """Existing ca.* + empty tls-bump/ → bump holds a copy with the same SPKI; status legacy_shared."""
    box = _stack_harness(tmp_path)
    certs = box / "opt" / "amastan" / "certs"
    _seed_existing_appliance(certs)
    # Empty bump folder (as prep_tls_bump_ca creates before restore).
    bump = certs / "tls-bump"
    bump.mkdir(parents=True)
    assert not (bump / "ca.crt").exists()
    assert not (bump / "ca.key").exists()

    r = _run_tls_prep(box)
    assert r.returncode == 0, r.stdout + "\n" + r.stderr
    combined = r.stdout + "\n" + r.stderr
    assert RESTORE_LOG in combined, (
        f"must log the legacy restore line; got:\n{combined}"
    )

    assert (bump / "ca.crt").is_file() and (bump / "ca.key").is_file()
    assert _spki(bump / "ca.crt") == _spki(certs / "ca.crt"), (
        "empty bump on an existing appliance CA must restore the shared appliance CA "
        "(same SPKI), not mint a new Interception CA"
    )
    assert (bump / "ca.key").read_bytes() == (certs / "ca.key").read_bytes()
    # Must NOT be a freshly minted Interception CA.
    assert _cn(bump / "ca.crt") != INTERCEPTION_CA_CN or _spki(bump / "ca.crt") == _spki(
        certs / "ca.crt"
    )

    status = ca_lifecycle.interception_ca_status(certs)
    assert status.get("state") == "legacy_shared", status
    assert status.get("legacy_shared") is True

    owners = _owner_log(certs)
    assert any(
        rel == "tls-bump/ca.key" and owner == f"{MANAGER_UID}:{BUMP_GID}" and mode == "0440"
        for rel, owner, mode in owners
    ), owners
    assert any(
        rel == "tls-bump/ca.crt" and owner == f"{MANAGER_UID}:{BUMP_GID}" and mode == "0444"
        for rel, owner, mode in owners
    ), owners


def test_fresh_empty_root_still_mints_split_interception_ca(tmp_path: Path):
    """Fresh empty root: same-boot mint of Appliance + Interception (unchanged)."""
    box = _stack_harness(tmp_path)
    certs = box / "opt" / "amastan" / "certs"
    r = _run_tls_prep(box)
    assert r.returncode == 0, r.stdout + "\n" + r.stderr
    assert _cn(certs / "ca.crt") == APPLIANCE_CA_CN
    assert _cn(certs / "tls-bump" / "ca.crt") == INTERCEPTION_CA_CN
    assert _spki(certs / "tls-bump" / "ca.crt") != _spki(certs / "ca.crt")
    status = ca_lifecycle.interception_ca_status(certs)
    assert status.get("state") == "split", status
    assert status.get("legacy_shared") is False


def test_tls_bootstrap_does_not_mint_when_appliance_already_exists(tmp_path: Path):
    """Direct tls-bootstrap: existing ca.* + empty bump must NOT mint Interception CA.

    Today's bug (tls-bootstrap.py empty-bump branch): mints a new Interception CA whenever
    the bump pair is absent, even when the appliance CA already existed — silent split.
    """
    certs = tmp_path / "certs"
    certs.mkdir()
    pem, key = generate_ca_pem(common_name=APPLIANCE_CA_CN, valid_days=30, key_size=2048)
    (certs / "ca.crt").write_text(pem, encoding="utf-8")
    (certs / "ca.key").write_text(key, encoding="utf-8")
    bump = certs / "tls-bump"
    bump.mkdir()

    r = subprocess.run(
        [
            sys.executable,
            "-I",
            str(TLS_BOOTSTRAP),
            "--certs-dir",
            str(certs),
            "--data-ip",
            "10.0.3.15",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(ROOT),
    )
    assert r.returncode == 0, r.stdout + "\n" + r.stderr
    # Must not have minted a new Interception pair (prep_safe restore is the shell path;
    # bootstrap itself must leave bump empty or only after a same-boot appliance mint).
    if (bump / "ca.crt").is_file():
        assert _spki(bump / "ca.crt") == _spki(certs / "ca.crt"), (
            "MUTATION: tls-bootstrap minted a distinct Interception CA while the "
            "appliance CA already existed — enrolled PCs would stop trusting HTTPS leaves"
        )
        assert _cn(bump / "ca.crt") != INTERCEPTION_CA_CN or _spki(bump / "ca.crt") == _spki(
            certs / "ca.crt"
        )
    # Preferred: leave empty for prep_tls_bump_ca to restore via prep_safe.
    # Either empty or legacy shared is OK; split is not.


def test_mutation_mint_on_existing_appliance_would_fail(tmp_path: Path):
    """Mutation guard: stack prep must restore legacy shared, never silent-split.

    Re-enabling unconditional mint (or skipping the prep_safe restore) fails here.
    """
    box = _stack_harness(tmp_path)
    certs = box / "opt" / "amastan" / "certs"
    _seed_existing_appliance(certs)
    (certs / "tls-bump").mkdir(parents=True)

    r = _run_tls_prep(box)
    assert r.returncode == 0, r.stdout + "\n" + r.stderr

    bump_crt = certs / "tls-bump" / "ca.crt"
    assert bump_crt.is_file(), (
        "empty bump on existing appliance CA must be restored to a shared copy"
    )
    assert _spki(bump_crt) == _spki(certs / "ca.crt"), (
        "MUTATION: minting Interception CA when appliance CA already existed "
        "(empty bump) — enrolled PCs would stop trusting HTTPS leaves"
    )
    assert ca_lifecycle.interception_ca_status(certs).get("state") == "legacy_shared"


def test_lone_bump_file_still_hard_refuses(tmp_path: Path):
    """A lone file in tls-bump/ (crt without key or key without crt) stays a hard refusal.

    Invoke tls-bootstrap directly: prep_tls early-returns when leaves already exist, so the
    refusal lives in tls-bootstrap (same as today).
    """
    certs = tmp_path / "certs"
    certs.mkdir()
    pem, key = generate_ca_pem(common_name=APPLIANCE_CA_CN, valid_days=30, key_size=2048)
    (certs / "ca.crt").write_text(pem, encoding="utf-8")
    (certs / "ca.key").write_text(key, encoding="utf-8")
    bump = certs / "tls-bump"
    bump.mkdir()
    (bump / "ca.crt").write_text(pem, encoding="utf-8")
    # No ca.key — lone crt.

    r = subprocess.run(
        [
            sys.executable,
            "-I",
            str(TLS_BOOTSTRAP),
            "--certs-dir",
            str(certs),
            "--data-ip",
            "10.0.3.15",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(ROOT),
    )
    assert r.returncode != 0, "lone tls-bump/ca.crt must refuse, not mint or restore over it"
    assert "only ca.crt exists" in (r.stdout + r.stderr)


def test_prep_tls_bump_ca_source_restores_legacy_when_empty():
    """Source contract: prep_tls_bump_ca restores the shared copy + logs the plain line."""
    lib = LIB.read_text(encoding="utf-8")
    assert RESTORE_LOG in lib, (
        "prep_tls_bump_ca must log the exact legacy-restore line when empty bump "
        "meets an existing appliance CA"
    )
    assert "prep_safe copy" in lib
    # tls-bootstrap must still know how to mint Interception on fresh installs.
    text = TLS_BOOTSTRAP.read_text(encoding="utf-8")
    assert INTERCEPTION_CA_CN in text
