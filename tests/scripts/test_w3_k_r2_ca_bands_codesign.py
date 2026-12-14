"""W3-K round 2: F-148 lifetime bands in read_status; P-a codesign CN guard."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt.ca_store import leaf_warn_days, read_status  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_codesign_leaf_pem, issue_leaf_pem  # noqa: E402


def _pair(tmp_path: Path, *, leaf_days: int = 30, ca_days: int = 365) -> tuple[Path, Path, Path]:
    ca_pem, ca_key = generate_ca_pem(common_name="Band Align CA", valid_days=ca_days, key_size=2048)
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
    return ca_crt, ca_key_path, leaf_crt


def test_default_leaf_warn_is_auto_renew_overdue_floor(monkeypatch) -> None:
    """F-148: without LEAF_WARN_DAYS, leaf warn is the overdue floor (~6.979d), not 21 or 9."""
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("_LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("LEAF_VALID_DAYS", raising=False)
    monkeypatch.delenv("ROTATE_BEFORE_DAYS", raising=False)
    monkeypatch.delenv("CHECK_INTERVAL_SECONDS", raising=False)
    warn = leaf_warn_days()
    assert warn == pytest.approx(7 - 1800 / 86400, abs=1e-6)
    assert warn < 9.0, "9-to-7 day band must stay ok for auto-renewed leaves"


def test_read_status_ca_uses_ca_lifetime_band(tmp_path: Path, monkeypatch) -> None:
    """F-148: CA health is assessed against 30% of the CA's own lifetime, not the leaf warn."""
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("_LEAF_WARN_DAYS", raising=False)
    # CA ~365d → warn at ~109.5d. A fresh CA with ~365 days left is healthy.
    ca_crt, _ca_key, leaf_crt = _pair(tmp_path, leaf_days=30, ca_days=365)
    status = read_status(ca_cert=ca_crt, leaf_cert=leaf_crt)
    assert status["ca"]["health"] == "healthy"
    assert "ca_expiring" not in status["warnings"]
    # Leaf at ~30d is above the overdue floor → healthy.
    assert status["leaf"]["health"] == "healthy"
    assert status["leaf"]["days_left"] > status["warn_days"]
    assert status["warn_days"] == pytest.approx(7 - 1800 / 86400, abs=1e-3)


def test_read_status_leaf_nine_days_is_healthy(tmp_path: Path, monkeypatch) -> None:
    """F-148: 9 days left on an auto-renewed leaf is still ok (renewal not overdue)."""
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("_LEAF_WARN_DAYS", raising=False)
    ca_crt, _ca_key, leaf_crt = _pair(tmp_path, leaf_days=9, ca_days=3650)
    status = read_status(ca_cert=ca_crt, leaf_cert=leaf_crt)
    assert status["leaf"]["days_left"] == pytest.approx(9, abs=0.5)
    assert status["leaf"]["health"] == "healthy"
    assert "leaf_expiring" not in status["warnings"]


def test_codesign_accepts_amastan_appliance_ca_prefix(tmp_path: Path) -> None:
    """P-a / P2: codesign guard accepts 'Amastan appliance CA' prefix and Pilot CA."""
    ca_pem, ca_key = generate_ca_pem(
        common_name="Amastan appliance CA — labbox",
        valid_days=30,
        key_size=2048,
    )
    ca_crt = tmp_path / "ca.crt"
    ca_key_path = tmp_path / "ca.key"
    ca_crt.write_text(ca_pem)
    ca_key_path.write_text(ca_key)
    leaf_pem, leaf_key = issue_codesign_leaf_pem(ca_crt, ca_key_path)
    assert "BEGIN CERTIFICATE" in leaf_pem
    assert "BEGIN" in leaf_key
