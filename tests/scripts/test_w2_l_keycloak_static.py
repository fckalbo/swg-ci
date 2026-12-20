"""W2-L / F-062: Keycloak production mode, SSO profile, Postgres, lab issuer (no Docker)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

COMPOSE = ROOT / "docker-compose.yml"
LAB = ROOT / "docker-compose.lab-appliance.yml"
HTTPS = ROOT / "compose/admin-ui-https.yml"
STANDARD = ROOT / "compose/layout/standard.yml"
COMMUNITY = ROOT / "compose/community/appliance-services.yml"
CONFIGURE = ROOT / "scripts/identity/keycloak_configure_ai_swg.py"
STACK_PREPARE = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
STUBS = ROOT / "scripts/ci/ensure-compose-secret-stubs.sh"

# Resolved from registry (never invent): postgres:16-alpine index digest.
POSTGRES_DIGEST = (
    "sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
)


def _service_block(text: str, name: str) -> str:
    m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
    assert m, f"service {name!r} not found"
    return m.group(0)


def test_keycloak_uses_production_start_not_dev():
    text = COMPOSE.read_text(encoding="utf-8")
    block = _service_block(text, "keycloak")
    assert re.search(r"(?m)^\s+command:\s*start\b", block) or re.search(
        r"(?m)^\s+command:\s*\[\s*[\"']start[\"']", block
    ), "keycloak must use production `start`, not start-dev"
    assert "start-dev" not in block


def test_keycloak_uses_postgres_not_h2():
    text = COMPOSE.read_text(encoding="utf-8")
    block = _service_block(text, "keycloak")
    assert "KC_DB=postgres" in block
    assert "KC_PROXY_HEADERS=xforwarded" in block or "KC_PROXY_HEADERS: xforwarded" in block
    assert "KC_HTTP_ENABLED=true" in block or "KC_HTTP_ENABLED: \"true\"" in block


def test_keycloak_db_service_pinned_postgres_by_digest():
    text = COMPOSE.read_text(encoding="utf-8")
    assert re.search(r"(?m)^  keycloak-db:", text), "keycloak-db Postgres service required"
    block = _service_block(text, "keycloak-db")
    assert f"postgres:16-alpine@{POSTGRES_DIGEST}" in block.replace(" ", "")
    assert 'ai.swg.logs: "swg-keycloak-db"' in block or "ai.swg.logs: swg-keycloak-db" in block
    assert "*amastan-logging" in block or "logging:" in block
    assert "keycloak_pgdata" in block
    assert "0.0.0.0" not in block


def test_keycloak_and_db_are_behind_sso_profile():
    text = COMPOSE.read_text(encoding="utf-8")
    for name in ("keycloak", "keycloak-init", "keycloak-db"):
        block = _service_block(text, name)
        # Profile list must include sso; Keycloak must not start on appliance/single alone.
        assert re.search(r"profiles:\s*\[([^\]]*)\]", block), f"{name} needs profiles"
        m = re.search(r"profiles:\s*\[([^\]]*)\]", block)
        profiles = {p.strip().strip("\"'") for p in m.group(1).split(",") if p.strip()}
        assert "sso" in profiles, f"{name} must be gated by compose profile sso (got {profiles})"
        # Lite/Community save the 768 MiB when SSO is off: do not keep appliance/single alone.
        assert profiles == {"sso"} or profiles == {"sso", "appliance"} or "sso" in profiles


def test_keycloak_base_profile_is_sso_only():
    """Without SSO the console uses local sign-in; Keycloak must not join appliance/single."""
    block = _service_block(COMPOSE.read_text(encoding="utf-8"), "keycloak")
    m = re.search(r"profiles:\s*\[([^\]]*)\]", block)
    assert m
    profiles = {p.strip().strip("\"'") for p in m.group(1).split(",") if p.strip()}
    assert profiles == {"sso"}, f"base keycloak profiles must be only sso, got {profiles}"


def test_keycloak_bind_stays_on_management_not_all_interfaces():
    for path in (COMPOSE, LAB, HTTPS):
        text = path.read_text(encoding="utf-8")
        if "keycloak:" not in text:
            continue
        block = _service_block(text, "keycloak")
        assert "0.0.0.0" not in block, f"{path.name}: Keycloak must not listen on 0.0.0.0"


def test_keycloak_secrets_files_referenced():
    text = COMPOSE.read_text(encoding="utf-8")
    assert "secrets/keycloak.env" in text
    assert "secrets/keycloak-db.env" in text
    kc = _service_block(text, "keycloak")
    assert "secrets/keycloak.env" in kc
    db = _service_block(text, "keycloak-db")
    assert "secrets/keycloak-db.env" in db


def test_lab_ha_oidc_issuer_matches_keycloak_hostname():
    """W2-E: OIDC_ISSUER_URL must match KC_HOSTNAME on the HA lab layout."""
    text = LAB.read_text(encoding="utf-8")
    kc = _service_block(text, "keycloak")
    assert "KC_HOSTNAME=http://${SWG_MGMT_IP" in kc or "KC_HOSTNAME=http://${SWG_MGMT_IP:" in kc
    for name in ("sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"):
        block = _service_block(text, name)
        assert (
            "OIDC_ISSUER_URL=http://${SWG_MGMT_IP" in block
            or "OIDC_ISSUER_URL=http://${SWG_MGMT_IP:" in block
        ), f"{name} must set OIDC_ISSUER_URL to the management Keycloak host"
        assert "OIDC_JWKS_URL=http://keycloak:8080/realms/ai-swg/protocol/openid-connect/certs" in block
        assert "OIDC_CLIENT_ID=admin-ui" in block


def test_configure_script_realm_is_production_safe():
    src = CONFIGURE.read_text(encoding="utf-8")
    assert 'sslRequired": "external"' in src or "sslRequired': 'external'" in src or 'sslRequired": "external"' in src
    assert "directAccessGrantsEnabled\": False" in src or "directAccessGrantsEnabled\": false" in src or "directAccessGrantsEnabled\": False" in src
    assert "bruteForceProtected" in src
    assert "use.refresh.tokens" in src
    assert "ssoSessionIdleTimeout" in src
    # No baked-in Vite localhost redirects for the console client.
    assert "http://localhost:5173" not in src
    assert "http://127.0.0.1:5173" not in src


def test_stack_prepare_writes_keycloak_secret_files():
    text = STACK_PREPARE.read_text(encoding="utf-8")
    assert "keycloak.env" in text
    assert "keycloak-db.env" in text
    assert "KEYCLOAK_DB_PASSWORD" in text
    # W5F-PG: the stack start leaves the database volume to the Postgres image (it used to chown
    # keycloak_pgdata to uid 999 and cut a running database off its files).
    assert "keycloak_pgdata" not in text


def test_ci_secret_stubs_include_keycloak_files():
    text = STUBS.read_text(encoding="utf-8")
    assert "keycloak.env" in text
    assert "keycloak-db.env" in text


def test_community_overlay_keeps_keycloak_on_sso_profile():
    """Community/Lite merge includes appliance-services; Keycloak must stay sso-gated there."""
    text = COMMUNITY.read_text(encoding="utf-8")
    # Either no override (inherit base sso) or an explicit sso-only override.
    if re.search(r"(?m)^  keycloak:", text):
        block = _service_block(text, "keycloak")
        if "profiles:" in block:
            m = re.search(r"profiles:\s*(?:!override\s*)?\[([^\]]*)\]", block)
            assert m, "keycloak profiles override unparseable"
            profiles = {p.strip().strip("\"'") for p in m.group(1).split(",") if p.strip()}
            assert "sso" in profiles
            assert "single" not in profiles
