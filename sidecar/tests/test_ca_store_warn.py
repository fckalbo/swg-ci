"""Leaf validity vs warn-band split for certmgmt.ca_store.read_status."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.ca_store import leaf_valid_days, leaf_warn_days, read_status  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402


def _pair(tmp_path: Path, *, leaf_days: int = 30, ca_days: int = 365) -> tuple[Path, Path]:
    ca_pem, ca_key = generate_ca_pem(common_name="Store Warn CA", valid_days=ca_days, key_size=2048)
    ca_crt = tmp_path / "ca.crt"
    ca_key_path = tmp_path / "ca.key"
    ca_crt.write_text(ca_pem)
    ca_key_path.write_text(ca_key)
    chain, _leaf_key = issue_leaf_pem(
        "swg.local",
        ca_crt,
        ca_key_path,
        validity_days=leaf_days,
    )
    leaf_crt = tmp_path / "server.crt"
    leaf_crt.write_text(chain)
    return ca_crt, leaf_crt


def test_default_warn_is_below_lab_leaf_lifetime(monkeypatch):
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("_LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("LEAF_VALID_DAYS", raising=False)
    # F-148: 21-day constant removed; default leaf warn is the auto-renew overdue floor.
    assert leaf_warn_days() == pytest.approx(7 - 1800 / 86400, abs=1e-6)
    assert leaf_valid_days() == 30
    assert leaf_warn_days() < leaf_valid_days()


def test_env_overrides_warn_and_validity(monkeypatch):
    monkeypatch.setenv("LEAF_WARN_DAYS", "21")
    monkeypatch.setenv("LEAF_VALID_DAYS", "90")
    assert leaf_warn_days() == 21.0
    assert leaf_valid_days() == 90
    monkeypatch.setenv("_LEAF_WARN_DAYS", "15")
    monkeypatch.delenv("LEAF_WARN_DAYS")
    assert leaf_warn_days() == 15.0


def test_read_status_healthy_iff_days_left_gt_warn(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("_LEAF_WARN_DAYS", raising=False)
    ca_crt, leaf_crt = _pair(tmp_path, leaf_days=30)

    healthy = read_status(ca_cert=ca_crt, leaf_cert=leaf_crt, warn_days=21)
    assert healthy["leaf"]["days_left"] > 21
    assert healthy["leaf"]["health"] == "healthy"
    assert healthy["health"] == "healthy"
    assert "leaf_expiring" not in healthy["warnings"]
    assert healthy["warn_days"] == 21
    assert "pem" not in healthy["ca"]
    assert "pem" not in healthy["leaf"]
    blob = str(healthy)
    assert "PRIVATE KEY" not in blob

    expiring = read_status(ca_cert=ca_crt, leaf_cert=leaf_crt, warn_days=30)
    assert expiring["leaf"]["days_left"] <= 30
    assert expiring["leaf"]["health"] == "approaching_expiry"
    assert expiring["health"] == "approaching_expiry"
    assert "leaf_expiring" in expiring["warnings"]


def test_short_leaf_is_expiring_at_lab_warn(tmp_path: Path):
    ca_crt, leaf_crt = _pair(tmp_path, leaf_days=10)
    status = read_status(ca_cert=ca_crt, leaf_cert=leaf_crt, warn_days=21)
    assert status["leaf"]["days_left"] <= 21
    assert status["leaf"]["health"] == "approaching_expiry"
    assert "leaf_expiring" in status["warnings"]
