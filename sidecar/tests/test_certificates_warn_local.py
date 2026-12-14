"""Sidecar local cert status warn/validity split (no FastAPI TestClient / HA)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from sidecar.app import cert_bands as bands
from sidecar.app import certificates as certs_mod

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))


def _write_lab_leaf_pair(certs_dir: Path, *, leaf_days: int = 30, ca_days: int = 365) -> None:
    from certmgmt.crypto import generate_ca_pem, issue_leaf_pem

    ca_pem, ca_key = generate_ca_pem(common_name="Warn Split CA", valid_days=ca_days, key_size=2048)
    (certs_dir / "ca.crt").write_text(ca_pem)
    (certs_dir / "ca.key").write_text(ca_key)
    chain, leaf_key = issue_leaf_pem(
        "swg.local",
        certs_dir / "ca.crt",
        certs_dir / "ca.key",
        validity_days=leaf_days,
    )
    (certs_dir / "server.crt").write_text(chain)
    (certs_dir / "server.key").write_text(leaf_key)


def test_leaf_warn_days_reconciled_to_auto_renew_floor(monkeypatch):
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("_LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("LEAF_VALID_DAYS", raising=False)
    monkeypatch.delenv("ROTATE_BEFORE_DAYS", raising=False)
    monkeypatch.delenv("CHECK_INTERVAL_SECONDS", raising=False)
    assert certs_mod._leaf_warn_days() == pytest.approx(bands.auto_renew_warn_below_days(), abs=1e-9)
    assert certs_mod._leaf_valid_days() == 30
    monkeypatch.setenv("LEAF_WARN_DAYS", "21")
    monkeypatch.setenv("LEAF_VALID_DAYS", "90")
    assert certs_mod._leaf_warn_days() == 21.0
    assert certs_mod._leaf_valid_days() == 90


def test_local_status_healthy_when_renewal_not_due(monkeypatch, tmp_path):
    monkeypatch.setenv("SWG_CERTS_DIR", str(tmp_path))
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    monkeypatch.delenv("_LEAF_WARN_DAYS", raising=False)
    _write_lab_leaf_pair(tmp_path, leaf_days=30)
    out = certs_mod._local_status()
    assert out["warn_days"] == pytest.approx(bands.auto_renew_warn_below_days(), abs=1e-6)
    assert out["leaf"]["days_left"] > out["warn_days"]
    assert out["leaf"]["auto_renewed"] is True
    assert out["leaf"]["health"] == "healthy"
    assert out["ca"]["auto_renewed"] is False
    assert out["health"] == "healthy"
    assert "leaf_expiring" not in out["warnings"]


def test_local_status_expiring_when_renewal_overdue(monkeypatch, tmp_path):
    monkeypatch.setenv("SWG_CERTS_DIR", str(tmp_path))
    monkeypatch.delenv("LEAF_WARN_DAYS", raising=False)
    _write_lab_leaf_pair(tmp_path, leaf_days=2)
    out = certs_mod._local_status()
    assert out["leaf"]["days_left"] <= 3
    assert out["leaf"]["health"] == "approaching_expiry"
    assert out["health"] == "approaching_expiry"
    assert "leaf_expiring" in out["warnings"]


def test_maybe_publish_ca_stage_timeout_uses_existing_catalog_event(monkeypatch):
    import asyncio

    published: list[tuple[str, dict]] = []

    class _Svc:
        async def publish(self, event_id: str, **fields):
            published.append((event_id, fields))

    monkeypatch.setattr(certs_mod, "_CA_TIMEOUT_PUBLISHED_AT", None)
    monkeypatch.setattr(
        "sidecar.app.notifications.service.get_notification_service",
        lambda: _Svc(),
    )
    status = {
        "ca_rotation": {"status": "pending_confirm"},
        "timeout_no_admin_action": {
            "sla_hours": 24.0,
            "elapsed_hours": 25.1,
            "exceeded": True,
            "staged_at": "2026-10-18T21:00:00+00:00",
        },
        "leaf": {"days_left": 26.0},
    }
    asyncio.run(certs_mod.maybe_publish_ca_stage_timeout(status))
    assert published and published[0][0] == "cert.leaf_expiring"
    assert published[0][1]["timeout_no_admin_action"] is True
    asyncio.run(certs_mod.maybe_publish_ca_stage_timeout(status))
    assert len(published) == 1


def test_maybe_publish_skips_when_sla_not_exceeded(monkeypatch):
    import asyncio

    async def _boom(*_a, **_k):
        raise AssertionError("must not publish before 24h SLA")

    monkeypatch.setattr(
        "sidecar.app.notifications.service.get_notification_service",
        lambda: type("S", (), {"publish": _boom})(),
    )
    status = {
        "ca_rotation": {"status": "pending_confirm"},
        "timeout_no_admin_action": {
            "sla_hours": 24.0,
            "elapsed_hours": 0.01,
            "exceeded": False,
            "staged_at": "2026-10-19T21:00:00+00:00",
        },
    }
    asyncio.run(certs_mod.maybe_publish_ca_stage_timeout(status))
