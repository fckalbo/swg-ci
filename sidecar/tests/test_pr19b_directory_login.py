"""PR19b: directory login-smoke honesty + ldap:// vs LDAPS disclosure."""

from __future__ import annotations

from sidecar.app.admin_keycloak_ldap import (
    DIRECTORY_IDENTITY_HONESTY,
    LOGIN_SMOKE_HONESTY,
    _tls_honesty_from_connection,
)


def test_tls_lab_plaintext_ldap() -> None:
    t = _tls_honesty_from_connection(connection_url="ldap://192.168.122.20:389", use_start_tls=False)
    assert t["scheme"] == "ldap"
    assert t["lab_plaintext"] is True
    assert "LDAPS" in t["honesty"] or "ldaps" in t["honesty"].lower()


def test_tls_ldaps_not_plaintext() -> None:
    t = _tls_honesty_from_connection(connection_url="ldaps://dc.example.com:636", use_start_tls=False)
    assert t["scheme"] == "ldaps"
    assert t["lab_plaintext"] is False


def test_tls_starttls_not_plaintext() -> None:
    t = _tls_honesty_from_connection(connection_url="ldap://dc.example.com:389", use_start_tls=True)
    assert t["scheme"] == "ldap"
    assert t["lab_plaintext"] is False


def test_honesty_bans() -> None:
    for text in (DIRECTORY_IDENTITY_HONESTY, LOGIN_SMOKE_HONESTY):
        low = text.lower()
        assert "does not replace" in low
        assert "sso" in low and "mfa" in low
        assert "crm" in low
        assert "sso replaced" not in low
        assert "mfa replaced" not in low
