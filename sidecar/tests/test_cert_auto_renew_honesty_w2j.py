"""W2-J: unknown/missing Admin UI source is never auto-renewed; one voice on status."""

from __future__ import annotations

from pathlib import Path

import pytest

from sidecar.app import certificates as certs_mod
from sidecar.app.cert_bands import cert_expiry_band

ROOT = Path(__file__).resolve().parents[2]
ALERT_RULES = ROOT / "monitoring" / "prometheus" / "alert-rules.yml"


@pytest.mark.parametrize(
    "source,auto",
    [
        ("ca-issued", True),
        ("imported", False),
        ("", False),
        ("unknown", False),
        (None, False),
    ],
)
def test_admin_ui_auto_renewed_fail_closed(source: str | None, auto: bool) -> None:
    admin: dict = {"present": True, "days_left": 100.0}
    if source is not None:
        admin["source"] = source
    out = certs_mod._enrich_status_payload({"admin_ui": admin, "leaf_valid_days": 30})
    assert out["admin_ui"]["auto_renewed"] is auto
    band = cert_expiry_band(100.0, lifetime_days=397.0, auto_renewed=auto)
    assert out["admin_ui"]["expiry_band"] == band
    if not auto:
        assert band == "warn"
    else:
        assert band == "ok"


def test_admin_ui_auto_renewed_helper_fail_closed() -> None:
    assert certs_mod.admin_ui_is_auto_renewed("ca-issued") is True
    assert certs_mod.admin_ui_is_auto_renewed("imported") is False
    assert certs_mod.admin_ui_is_auto_renewed("") is False
    assert certs_mod.admin_ui_is_auto_renewed(None) is False
    assert certs_mod.admin_ui_is_auto_renewed("mystery") is False


def test_enrich_replaces_manager_expiry_warnings() -> None:
    """Rotator may still say leaf_expiring at 15d; API must speak cert_bands only.

    A real manager marks a 30-day MITM leaf with 15 days left as
    ``approaching_expiry`` (LEAF_WARN_DAYS=21). That is an expiry verdict: the
    sidecar band must decide, so band ``ok`` yields ``healthy`` and the old
    21-day warning names stay dropped.
    """
    payload = {
        "leaf_valid_days": 30,
        "warnings": ["leaf_expiring", "ca_expiring", "rotator_other"],
        "health": "approaching_expiry",
        "leaf": {"present": True, "days_left": 15.0, "health": "approaching_expiry"},
        "ca": {
            "present": True,
            "days_left": 2000.0,
            "lifetime_days": 3650.0,
            "health": "healthy",
        },
        "admin_ui": {
            "present": True,
            "days_left": 15.0,
            "source": "ca-issued",
            "health": "approaching_expiry",
        },
    }
    out = certs_mod._enrich_status_payload(payload)
    assert "leaf_expiring" not in out["warnings"]
    assert "ca_expiring" not in out["warnings"]
    assert "rotator_other" in out["warnings"]
    assert out["leaf"]["expiry_band"] == "ok"
    assert out["admin_ui"]["expiry_band"] == "ok"
    assert out["leaf"]["health"] == "healthy"
    assert out["admin_ui"]["health"] == "healthy"


def test_prometheus_admin_ui_rules_gate_on_auto_renewed_gauge() -> None:
    text = ALERT_RULES.read_text(encoding="utf-8")
    assert "amastan_admin_ui_cert_auto_renewed" in text
    assert "amastan_admin_ui_cert_lifetime_days" in text
    assert "6.979166666666667" in text
    # Non-auto lifetime shares appear as ratios or absolute expressions.
    assert ("0.30" in text or "0.3" in text) and ("0.10" in text or "0.1" in text)


def test_query_admin_ui_band_respects_auto_flag() -> None:
    from sidecar.app.notifications import query as query_mod

    assert (
        query_mod.cert_expiry_band(100.0, lifetime_days=397.0, auto_renewed=False) == "warn"
    )
    assert (
        query_mod.cert_expiry_band(100.0, lifetime_days=397.0, auto_renewed=True) == "ok"
    )
