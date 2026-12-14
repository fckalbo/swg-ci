"""W3-K round 2: Keycloak groups on directory client; least-privilege role set."""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GROUPS = ROOT / "sidecar/app/access/keycloak_groups.py"
CONFIGURE = ROOT / "scripts/identity/keycloak_configure_ai_swg.py"
SIDECAR_APP = ROOT / "sidecar/app"

# Documented realm-management roles for directory + Keycloak groups (F-168 / P2 / CTO r3).
# manage-realm is required: Keycloak has no narrower role for creating/updating components,
# and LDAP user storage providers are components. Without it, saving directory settings breaks.
# Net effect versus master admin password (5549e3ae): a realm-scoped service account; the
# sidecar never uses a master-realm client or KEYCLOAK_ADMIN_PASSWORD for directory work.
DIRECTORY_CLIENT_ROLES = (
    "manage-realm",
    "manage-users",
    "view-users",
    "query-users",
    "query-groups",
    "view-realm",
)


def test_keycloak_groups_uses_directory_client_not_admin_password() -> None:
    text = GROUPS.read_text(encoding="utf-8")
    assert "KEYCLOAK_ADMIN_PASSWORD" not in text, (
        "keycloak_groups must not gate or post KEYCLOAK_ADMIN_PASSWORD"
    )
    assert "client_credentials" in text, (
        "keycloak_groups must use the directory client (client_credentials)"
    )
    grants = re.findall(r'["\']grant_type["\']\s*:\s*["\'](\w+)["\']', text)
    assert grants, "expected an explicit grant_type in the token request"
    assert all(g == "client_credentials" for g in grants), f"unexpected grants: {grants}"


def test_no_keycloak_admin_password_posted_in_sidecar_app() -> None:
    """After F-168 + r2: nothing under sidecar/app posts KEYCLOAK_ADMIN_PASSWORD."""
    hits: list[str] = []
    for path in SIDECAR_APP.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "KEYCLOAK_ADMIN_PASSWORD" not in text:
            continue
        # config.py may still *define* the setting; it must not be posted as a password grant.
        if path.name == "config.py":
            continue
        if re.search(r'["\']password["\']\s*:\s*.*KEYCLOAK_ADMIN_PASSWORD', text):
            hits.append(str(path.relative_to(ROOT)))
        if "password" in text and "KEYCLOAK_ADMIN_PASSWORD" in text and "grant_type" in text:
            # password grant using the admin password
            if re.search(r'grant_type["\']?\s*:\s*["\']password["\']', text):
                hits.append(str(path.relative_to(ROOT)))
    assert not hits, "KEYCLOAK_ADMIN_PASSWORD still posted:\n" + "\n".join(hits)


def test_directory_client_role_set_includes_manage_realm_for_ldap_components() -> None:
    """CTO r3 / F-168: manage-realm required for LDAP component create/update.

    Keycloak exposes no narrower realm-management role for component CRUD; LDAP
    user storage providers are components. The rest of the set stays least-privilege
    for users/groups/realm view. No master-realm client and no admin-password grant.
    """
    text = CONFIGURE.read_text(encoding="utf-8")
    # Extract the want = (...) tuple near ensure_directory_client.
    m = re.search(
        r"want\s*=\s*(\([^)]+\))",
        text[text.find("ensure_directory_client") :],
    )
    assert m, "ensure_directory_client must define want = (...roles...)"
    want = ast.literal_eval(m.group(1))
    assert "manage-realm" in want, (
        "manage-realm required for LDAP component create/update; got " f"{want}"
    )
    for role in DIRECTORY_CLIENT_ROLES:
        assert role in want, f"directory client roles must include {role!r}; got {want}"
    # The documented set is exactly what we assign (no extras that broaden the client).
    assert set(want) == set(DIRECTORY_CLIENT_ROLES), (
        f"document the role set in this test: got {want}, want {DIRECTORY_CLIENT_ROLES}"
    )
    # Comment must document why manage-realm stays (LDAP components).
    section = text[text.find("ensure_directory_client") :]
    assert "LDAP" in section or "ldap" in section or "component" in section.lower()
    # Directory client setup must not post an admin-password grant.
    assert not re.search(
        r'grant_type["\']?\s*:\s*["\']password["\']',
        section,
    ), "ensure_directory_client must not use a password grant"
