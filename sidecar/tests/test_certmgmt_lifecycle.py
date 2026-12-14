"""Unit tests for guided CA lifecycle (stage conflict + atomic confirm)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_codesign_leaf_pem  # noqa: E402


def test_start_rejects_while_pending(tmp_path: Path):
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text("x")
    ca_key.write_text("x")
    meta = ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt,
        ca_key=ca_key,
        body={"common_name": "First Staged CA", "validity_years": 5, "key_size": 2048},
    )
    assert meta["status"] == "pending_confirm"
    with pytest.raises(ca_lifecycle.CaRotationConflict):
        ca_lifecycle.start_ca_rotation(
            ca_cert=ca_crt,
            ca_key=ca_key,
            body={"common_name": "Second Staged CA", "key_size": 2048},
        )


def test_confirm_atomic_promote_changes_fingerprint(tmp_path: Path):
    active_pem, active_key = generate_ca_pem(common_name="Active CA", valid_days=30, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(active_pem)
    ca_key.write_text(active_key)
    before = fingerprint_sha256(load_pem_cert(ca_crt))

    staged = ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt,
        ca_key=ca_key,
        body={"common_name": "Promoted CA", "country": "US", "key_size": 2048},
    )
    assert staged["fingerprint_sha256"] != before

    confirmed = ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)
    assert confirmed["status"] == "activated"
    after = fingerprint_sha256(load_pem_cert(ca_crt))
    assert after == staged["fingerprint_sha256"]
    assert after != before
    assert not (tmp_path / ".ca-rotate" / "ca.crt.new").exists()
    assert ca_lifecycle.rotation_state(ca_crt)["status"] == "activated"
    backup_crt = tmp_path / ".ca-rotate" / "backup" / "ca.crt"
    assert backup_crt.is_file()
    assert fingerprint_sha256(load_pem_cert(backup_crt)) == before


def test_confirm_without_stage_raises(tmp_path: Path):
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text("x")
    ca_key.write_text("x")
    with pytest.raises(FileNotFoundError):
        ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)


def test_pending_exposes_timeout_no_admin_action(tmp_path: Path):
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text("x")
    ca_key.write_text("x")
    meta = ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt,
        ca_key=ca_key,
        body={"common_name": "SLA CA", "validity_years": 5, "key_size": 2048},
    )
    assert meta["status"] == "pending_confirm"
    assert meta["staged_at"]
    timeout = meta["timeout_no_admin_action"]
    assert timeout["sla_hours"] == 24.0
    assert timeout["exceeded"] is False
    assert timeout["elapsed_hours"] < 1.0

    state = ca_lifecycle.rotation_state(ca_crt)
    assert state["status"] == "pending_confirm"
    again = state["timeout_no_admin_action"]
    assert again["sla_hours"] == 24.0
    assert again["exceeded"] is False
    assert again["staged_at"]


def test_timeout_exceeded_when_staged_at_old(tmp_path: Path):
    import datetime as dt
    import json

    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text("x")
    ca_key.write_text("x")
    ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt,
        ca_key=ca_key,
        body={"common_name": "Old SLA CA", "key_size": 2048},
    )
    state_path = tmp_path / ".ca-rotate" / "state.json"
    data = json.loads(state_path.read_text(encoding="utf-8"))
    data["staged_at"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=25)).isoformat()
    state_path.write_text(json.dumps(data), encoding="utf-8")

    timeout = ca_lifecycle.rotation_state(ca_crt)["timeout_no_admin_action"]
    assert timeout["sla_hours"] == 24.0
    assert timeout["elapsed_hours"] >= 24.0
    assert timeout["exceeded"] is True


def test_abort_discards_stage_keeps_backup(tmp_path: Path):
    first_pem, first_key = generate_ca_pem(common_name="First CA", valid_days=30, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(first_pem)
    ca_key.write_text(first_key)
    ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt,
        ca_key=ca_key,
        body={"common_name": "Second CA", "key_size": 2048},
    )
    ca_lifecycle.confirm_ca_rotation(ca_cert=ca_crt, ca_key=ca_key)
    live_after_confirm = fingerprint_sha256(load_pem_cert(ca_crt))
    # W2-PF11 / CTO ruling (23): no old CA key is kept after a confirm; the old certificate
    # (public) stays in the backup.
    assert not (tmp_path / ".ca-rotate" / "backup" / "ca.key").exists()
    backup_crt = tmp_path / ".ca-rotate" / "backup" / "ca.crt"
    assert backup_crt.is_file()
    backup_bytes = backup_crt.read_bytes()

    ca_lifecycle.start_ca_rotation(
        ca_cert=ca_crt,
        ca_key=ca_key,
        body={"common_name": "Throwaway GUI CA", "key_size": 2048},
    )
    aborted = ca_lifecycle.abort_ca_rotation(ca_cert=ca_crt)
    assert aborted["status"] == "idle"
    assert aborted["aborted"] is True
    assert aborted["backup_present"] is True
    assert not (tmp_path / ".ca-rotate" / "ca.crt.new").exists()
    assert not (tmp_path / ".ca-rotate" / "ca.key.new").exists()
    assert ca_lifecycle.rotation_state(ca_crt)["status"] == "idle"
    assert fingerprint_sha256(load_pem_cert(ca_crt)) == live_after_confirm
    assert backup_crt.read_bytes() == backup_bytes


def test_abort_without_stage_raises(tmp_path: Path):
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text("x")
    ca_key.write_text("x")
    with pytest.raises(FileNotFoundError):
        ca_lifecycle.abort_ca_rotation(ca_cert=ca_crt)


def test_codesign_refuses_non_pilot_ca(tmp_path: Path):
    pem, key = generate_ca_pem(common_name="Browser GUI Test CA", valid_days=30, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    with pytest.raises(ValueError, match="refuse codesign from non-appliance CA"):
        issue_codesign_leaf_pem(ca_crt, ca_key)


def test_codesign_from_pilot_ca(tmp_path: Path):
    pem, key = generate_ca_pem(common_name="AI-SWG Pilot CA", valid_days=30, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key = tmp_path / "ca.key"
    ca_crt.write_text(pem)
    ca_key.write_text(key)
    leaf, _leaf_key = issue_codesign_leaf_pem(ca_crt, ca_key)
    assert "BEGIN CERTIFICATE" in leaf
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    cert = x509.load_pem_x509_certificate(leaf.encode("utf-8"))
    assert cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "AI-SWG Pilot CA"
