"""PR19 directory identity honesty fields on GET /admin/identity/ldap."""

from __future__ import annotations

from sidecar.app.admin_keycloak_ldap import (
    DIRECTORY_IDENTITY_HONESTY,
    _enrich_ldap_honesty,
    _last_sync_iso_from_component,
    _last_sync_ok_from_test,
)


def test_directory_honesty_copy_does_not_claim_sso_mfa_replace() -> None:
    """Verify directory honesty copy does not claim sso mfa replace."""
    hon = DIRECTORY_IDENTITY_HONESTY
    assert "Does not replace" in hon
    assert "SSO" in hon and "MFA" in hon
    assert "CRM" in hon
    low = hon.lower()
    assert "sso replaced" not in low
    assert "mfa replaced" not in low
    assert "replaces sso" not in low
    assert "replaces mfa" not in low


def test_enrich_ldap_honesty_fields() -> None:
    """Verify enrich ldap honesty fields."""
    out = _enrich_ldap_honesty(
        {"configured": True, "status": "Active"},
        keycloak_admin_ok=True,
        last_sync="2026-10-21T21:00:00Z",
        last_test={"ok": True, "detail": "bind ok"},
    )
    assert out["honesty"] == DIRECTORY_IDENTITY_HONESTY
    assert out["keycloakAdminOk"] is True
    assert out["last_sync"] == "2026-10-21T21:00:00Z"
    assert out["lastSyncOk"] is True
    assert out["claims"]["replaces_sso"] is False
    assert out["claims"]["crm"] is False


def test_last_sync_ok_from_test_none_when_missing() -> None:
    """Verify last sync ok from test none when missing."""
    assert _last_sync_ok_from_test(None) is None
    assert _last_sync_ok_from_test({}) is None
    assert _last_sync_ok_from_test({"ok": False}) is False
    assert _last_sync_ok_from_test({"ok": True}) is True


def test_last_sync_iso_from_component_millis() -> None:
    """Verify last sync iso from component millis."""
    # 2026-10-21T21:00:00Z ≈ 1761075600000 ms (approx); use a fixed epoch.
    ms = 1_700_000_000_000  # 2023-11-14T22:13:20Z
    iso = _last_sync_iso_from_component({"config": {"lastSync": [str(ms)]}})
    assert iso is not None
    assert iso.endswith("Z")
    assert _last_sync_iso_from_component(None) is None
    assert _last_sync_iso_from_component({"config": {}}) is None
