"""W3-K F-168: scoped Keycloak directory client; KEYCLOAK_ADMIN_PASSWORD leaves sidecars."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIGURE = ROOT / "scripts/identity/keycloak_configure_ai_swg.py"
LDAP = ROOT / "sidecar/app/admin_keycloak_ldap.py"
COMPOSE = ROOT / "docker-compose.yml"


def test_configure_script_creates_directory_client() -> None:
    text = CONFIGURE.read_text(encoding="utf-8")
    assert "ai-swg-directory" in text or "directory" in text.lower() and "client" in text.lower(), (
        "keycloak_configure_ai_swg.py must create a scoped directory federation client"
    )
    # Must mint or accept a client secret for the sidecar (not the master admin password).
    assert "KEYCLOAK_DIRECTORY_CLIENT" in text or "directory_client" in text.lower()


def test_ldap_module_uses_directory_client_not_only_master_password() -> None:
    text = LDAP.read_text(encoding="utf-8")
    assert "KEYCLOAK_DIRECTORY_CLIENT" in text or "client_credentials" in text or "client-credentials" in text, (
        "admin_keycloak_ldap must authenticate with the scoped client (F-168)"
    )
    assert "Directory settings need SSO to restart once" in text, (
        "upgrade path: console message until the client exists"
    )


def test_compose_sidecars_do_not_interpolate_keycloak_admin_password() -> None:
    text = COMPOSE.read_text(encoding="utf-8")
    for name in ("sidecar", "sidecar-a", "sidecar-b"):
        m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
        if not m:
            continue
        block = m.group(0)
        env = block.split("environment:", 1)[1] if "environment:" in block else ""
        assert "KEYCLOAK_ADMIN_PASSWORD" not in env, f"{name} must not list KEYCLOAK_ADMIN_PASSWORD"
