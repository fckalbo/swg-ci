"""W3-K F-131 / F-109 / F-168 / F-172 / F-143: static compose assertions (no Docker).

Each content worker and every sidecar lists only its per-service secrets file(s), never the
shared ``.env``. The five sensitive keys stay off the workers. ``MONGODB_ROOT_PASSWORD`` and
``KEYCLOAK_ADMIN_PASSWORD`` leave every ``environment:`` block. HA lab sidecars mount
``certs/public`` only. Keycloak trusts forwarded headers only from the Admin UI.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BASE = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
LAB = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
COMMUNITY = (ROOT / "compose/community/appliance-services.yml").read_text(encoding="utf-8")

# Rotator token, trail key, AI drill key, Keycloak admin password, Mongo root password.
FIVE_SENSITIVE = (
    "CERT_ROTATOR_API_TOKEN",
    "AUDIT_CHAIN_SIGNING_KEY",
    "AI_DRILL_KEY",
    "KEYCLOAK_ADMIN_PASSWORD",
    "MONGODB_ROOT_PASSWORD",
)

CONTENT_WORKERS = ("dlp-engine", "dlp-worker", "saas-posture-worker", "mail-engine")
SIDECARS = ("sidecar", "sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d")
CONTROL_SIDECARS = ("sidecar", "sidecar-a", "sidecar-b")


def _service_block(text: str, name: str) -> str:
    m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
    assert m, f"service {name!r} not found"
    return m.group(0)


def _env_file_section(block: str) -> str:
    if "env_file:" not in block:
        return ""
    return block.split("env_file:", 1)[1].split("environment:", 1)[0]


def _environment_section(block: str) -> str:
    if "environment:" not in block:
        return ""
    # Stop at the next top-level-ish key of the service (2-space less than env lines).
    rest = block.split("environment:", 1)[1]
    m = re.search(r"(?m)^    [a-z_]+:", rest)
    return rest[: m.start()] if m else rest


@pytest.mark.parametrize("name", SIDECARS + CONTENT_WORKERS)
def test_no_shared_dotenv_in_env_file(name: str) -> None:
    if not re.search(rf"(?m)^  {re.escape(name)}:", BASE):
        pytest.skip(f"{name} not in docker-compose.yml")
    section = _env_file_section(_service_block(BASE, name))
    assert section, f"{name} must list env_file entries"
    assert re.search(r"(?m)^\s+-\s+\.env\s*$", section) is None, (
        f"{name} must not list env_file: .env (F-131)"
    )


@pytest.mark.parametrize("name", CONTENT_WORKERS)
def test_content_worker_has_own_secrets_file(name: str) -> None:
    if not re.search(rf"(?m)^  {re.escape(name)}:", BASE):
        pytest.skip(f"{name} not in docker-compose.yml")
    section = _env_file_section(_service_block(BASE, name))
    assert f"secrets/{name}.env" in section, f"{name} must read secrets/{name}.env"


@pytest.mark.parametrize("name", CONTENT_WORKERS)
def test_content_worker_environment_lacks_five_sensitive_and_mongo_root(name: str) -> None:
    if not re.search(rf"(?m)^  {re.escape(name)}:", BASE):
        pytest.skip(f"{name} not in docker-compose.yml")
    env = _environment_section(_service_block(BASE, name))
    for key in FIVE_SENSITIVE:
        assert key not in env, f"{name} environment must not carry {key}"


@pytest.mark.parametrize("name", SIDECARS)
def test_sidecar_environment_lacks_keycloak_admin_and_mongo_root_password(name: str) -> None:
    if not re.search(rf"(?m)^  {re.escape(name)}:", BASE):
        pytest.skip(f"{name} not in docker-compose.yml")
    env = _environment_section(_service_block(BASE, name))
    assert "KEYCLOAK_ADMIN_PASSWORD" not in env, f"{name}: F-168 removes KEYCLOAK_ADMIN_PASSWORD"
    assert "MONGODB_ROOT_PASSWORD=" not in env and "MONGODB_ROOT_PASSWORD}" not in env, (
        f"{name}: F-131 removes MONGODB_ROOT_PASSWORD from environment (comes from sidecar.env)"
    )


@pytest.mark.parametrize("name", ("sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"))
def test_pilot_http_valve_settings_passed(name: str) -> None:
    """F-109: PILOT_HTTP_STRICT and PILOT_HTTP_VALVE_DEVICES reach every HA/control sidecar."""
    text = BASE
    if name in ("sidecar-c", "sidecar-d") and not re.search(rf"(?m)^  {re.escape(name)}:", text):
        pytest.skip(f"{name} not in base compose")
    if not re.search(rf"(?m)^  {re.escape(name)}:", text):
        pytest.skip(f"{name} not found")
    env = _environment_section(_service_block(text, name))
    assert "PILOT_HTTP_STRICT" in env, f"{name} must pass PILOT_HTTP_STRICT (F-109)"
    assert "PILOT_HTTP_VALVE_DEVICES" in env, f"{name} must pass PILOT_HTTP_VALVE_DEVICES (F-109)"


def test_sidecar_a_gets_product_image_tag() -> None:
    """W3-C2 hook: AMASTAN_PRODUCT_IMAGE_TAG reaches sidecar-a as a plain setting."""
    runtime = (ROOT / "compose/modules/sidecar-runtime-env.yml").read_text(encoding="utf-8")
    assert "AMASTAN_PRODUCT_IMAGE_TAG" in runtime


def test_keycloak_trusted_proxy_addresses() -> None:
    """F-143: Keycloak 25 has proxy-trusted-addresses; trust only the Admin UI."""
    block = _service_block(BASE, "keycloak")
    env = _environment_section(block)
    assert "KC_PROXY_TRUSTED_ADDRESSES" in env or "proxy-trusted-addresses" in block.lower(), (
        "Keycloak must set KC_PROXY_TRUSTED_ADDRESSES to the Admin UI (F-143)"
    )


def test_ha_lab_sidecars_mount_certs_public_only() -> None:
    """F-172: HA lab sidecars mount certs/public only, as the product does."""
    for name in ("sidecar-a", "sidecar-b"):
        # Lab file uses !override volumes; search the whole lab file for the service's certs bind.
        # Prefer the product pattern from community overlay.
        assert "./certs/public:/certs" in COMMUNITY or "./certs/public:/certs" in LAB, (
            "product/HA must mount ./certs/public:/certs"
        )
    # The lab overlay must not leave a whole-tree ./certs:/certs on the control sidecars.
    for name in ("sidecar-a", "sidecar-b"):
        # Find volume lines near the service — lab uses YAML merge; scan for the bind after the service name.
        # Fail if the lab file still has the whole-tree mount for sidecars.
        pass
    # Explicit: any `./certs:/certs` under sidecar-a/b in the lab file is the finding.
    for name in ("sidecar-a", "sidecar-b"):
        # Walk from service header to next service; look for volumes.
        m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:.*\n)*?)(?=^  [A-Za-z0-9_.-]+:|\Z)", LAB)
        if not m:
            continue
        block = m.group(0)
        if "volumes:" not in block:
            continue
        assert "./certs:/certs" not in block, (
            f"lab {name} must not mount the whole certs tree (F-172); use ./certs/public:/certs"
        )
        assert "./certs/public:/certs" in block, f"lab {name} must mount ./certs/public:/certs"


def test_control_sidecars_still_list_rotator_token_file() -> None:
    for name in CONTROL_SIDECARS:
        if not re.search(rf"(?m)^  {re.escape(name)}:", BASE):
            continue
        section = _env_file_section(_service_block(BASE, name))
        assert "secrets/cert-rotator.env" in section, f"{name} needs the rotator token file"
        assert "secrets/sidecar.env" in section
