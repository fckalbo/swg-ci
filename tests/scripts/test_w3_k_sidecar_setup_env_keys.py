"""W3-K-F1: Setup/SKU non-secret keys must reach sidecars after F-131 removed env_file: .env.

Proof Attempt 12 (N26): after W3-K dropped ``env_file: .env`` from the sidecars, Setup's
``ADMIN_USERNAME`` never reached ``sidecar-a``, so a fresh install bootstrapped ``admin``
instead of the Setup superadmin and console sign-in returned 401. ``ADMIN_TWO_STEP_SIGNIN``
and the SKU/Goblin/appeal/appliance-id keys were dropped the same way.

This module renders real ``docker compose config`` for Lite, Community, Standard and Lab-HA
with a synthetic Setup ``.env``. It must fail before the compose wiring fix and pass after.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import (  # noqa: E402
    FIXTURE_ENV,
    appliance_pack_argv,
    build_compose_test_env,
    compose_argv_with_env_file,
    deploy_print_compose_argv,
    render_goblin_fixture_dir,
    run_compose_config_in_temp_project,
)

# Exact Setup values (made-up; mirror Attempt 12's qaproof / two-step / SKU shape).
SETUP = {
    "ADMIN_USERNAME": "qaproof",
    "ADMIN_TWO_STEP_SIGNIN": "1",
    "SWG_ADMIN_FQDN": "admin.amastan.lab",
    "ADMIN_UI_SCHEME": "https",
    "SWG_SKU": "community-lite",
    "SWG_PACK_TYPE": "community_lite",
    "SWG_MAX_USERS": "25",
    "RBI_ENGINE": "goblin",
    "APPEAL_BYPASS_HOST": "10.0.3.15",
    "SWG_APPLIANCE_ID": "box-123",
    "DLP_ENGINE_INTERNAL_TOKEN": "fixture-dlp-engine-internal-token-0123456789ab",
    # Required elsewhere so compose can interpolate / validate; not the regression under test.
    "ADMIN_PASSWORD_HASH": "$2b$12$fixturehashxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "SWG_MGMT_IP": "10.0.2.15",
    "SWG_DATA_IP": "10.0.3.15",
}

# Non-secret Setup/SKU keys every control sidecar must receive with the Setup value.
CONTROL_SETUP_KEYS = (
    "ADMIN_USERNAME",
    "ADMIN_TWO_STEP_SIGNIN",
    "SWG_ADMIN_FQDN",
    "ADMIN_UI_SCHEME",
    "SWG_SKU",
    "SWG_PACK_TYPE",
    "SWG_MAX_USERS",
    "RBI_ENGINE",
    "APPEAL_BYPASS_HOST",
    "SWG_APPLIANCE_ID",
)

# Classify-only sidecars: pack/SKU/RBI/appeal/appliance id — never admin identity.
CLASSIFY_SETUP_KEYS = (
    "SWG_SKU",
    "SWG_PACK_TYPE",
    "SWG_MAX_USERS",
    "RBI_ENGINE",
    "APPEAL_BYPASS_HOST",
    "SWG_APPLIANCE_ID",
)

# Layouts where the product wires DLP engine calls on the control sidecar.
DLP_LAYOUTS = frozenset({"community", "standard", "lab-ha"})

CONTENT_WORKERS = ("dlp-engine", "dlp-worker", "saas-posture-worker", "mail-engine")
# Root/admin secrets that must never land on a content worker (F-131).
FORBIDDEN_ON_WORKERS = (
    "ADMIN_USERNAME",
    "ADMIN_PASSWORD_HASH",
    "ADMIN_TWO_STEP_SIGNIN",
    "CERT_ROTATOR_API_TOKEN",
    "AUDIT_CHAIN_SIGNING_KEY",
    "AI_DRILL_KEY",
    "KEYCLOAK_ADMIN_PASSWORD",
    "MONGODB_ROOT_PASSWORD",
    "MONGODB_ROOT_USER",
)

# Compose YAML that define the services W3-K stripped of env_file: .env.
COMPOSE_SOURCES = (
    ROOT / "docker-compose.yml",
    ROOT / "docker-compose.lab-appliance.yml",
    ROOT / "docker-compose.appliance-data.yml",
    ROOT / "compose/packs/community-pack.yml",
    ROOT / "compose/packs/lite-pack.yml",
)


def _lab_ha_argv() -> list[str]:
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", text, re.M)
    assert m, "HA_COMPOSE line not found in deploy-lab-appliance-ha.sh"
    return shlex.split(m.group(1))


def _service_block(text: str, name: str) -> str | None:
    m = re.search(rf"(?m)^  {re.escape(name)}:\n((?:    .*\n|\n)*)", text)
    return m.group(0) if m else None


def _env_file_section(block: str) -> str:
    if "env_file:" not in block:
        return ""
    return block.split("env_file:", 1)[1].split("environment:", 1)[0]


def _environment(svc: dict) -> dict[str, str]:
    raw = svc.get("environment") or {}
    if isinstance(raw, list):
        out: dict[str, str] = {}
        for item in raw:
            if isinstance(item, str) and "=" in item:
                k, v = item.split("=", 1)
                out[k] = v
        return out
    return {k: ("" if v is None else str(v)) for k, v in raw.items()}


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    # Every compose-render test takes this fixture: without docker they cannot run, so a gate
    # run (AMASTAN_REQUIRE_LIVE=1) fails and any other run shows a skip.
    if not shutil.which("docker"):
        if REQUIRE:
            pytest.fail("AMASTAN_REQUIRE_LIVE=1 but docker is not on PATH: compose config cannot render")
        pytest.skip("docker CLI required for compose config")
    e = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    # Setup values under test must come from the synthetic project .env / explicit env, not
    # whatever the shell or Goblin fixture already carries.
    for key in SETUP:
        e.pop(key, None)
    e.update(SETUP)
    return e


@pytest.fixture(scope="module")
def setup_dotenv() -> str:
    return "".join(f"{k}={v}\n" for k, v in SETUP.items())


@pytest.fixture(scope="module")
def layouts(env) -> list[tuple[str, list[str]]]:
    return [
        ("lite", compose_argv_with_env_file(appliance_pack_argv("lite", env))),
        ("community", compose_argv_with_env_file(appliance_pack_argv("community", env))),
        ("standard", deploy_print_compose_argv(layout="standard")),
        ("lab-ha", _lab_ha_argv()),
    ]


def test_compose_sources_never_list_shared_dotenv_in_env_file() -> None:
    """F-131 must stay intact: no service may re-add env_file: .env."""
    targets = (
        "sidecar",
        "sidecar-a",
        "sidecar-b",
        "sidecar-c",
        "sidecar-d",
        "dlp-engine",
        "dlp-worker",
        "saas-posture-worker",
        "mail-engine",
        "cert-rotator",
        "keycloak",
    )
    failures: list[str] = []
    for path in COMPOSE_SOURCES:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for name in targets:
            block = _service_block(text, name)
            if not block:
                continue
            section = _env_file_section(block)
            if re.search(r"(?m)^\s+-\s+\.env\s*$", section):
                failures.append(f"{path.relative_to(ROOT)} service {name}")
    assert not failures, "shared .env listed in env_file:\n" + "\n".join(failures)


@pytest.mark.parametrize(
    "layout_name",
    ["lite", "community", "standard", "lab-ha"],
)
def test_setup_keys_reach_control_sidecars(layouts, env, setup_dotenv, layout_name: str) -> None:
    """P0 N26: Setup's ADMIN_USERNAME / ADMIN_TWO_STEP_SIGNIN (and SKU companions) reach sidecar-a."""
    by_name = dict(layouts)
    argv = by_name[layout_name]
    cfg = run_compose_config_in_temp_project(argv, env, dotenv=setup_dotenv)
    services = cfg["services"]
    assert "sidecar-a" in services, f"{layout_name}: no sidecar-a in render: {sorted(services)}"

    control = ["sidecar-a"]
    if layout_name == "lab-ha":
        assert "sidecar-b" in services, f"{layout_name}: HA must render sidecar-b"
        control.append("sidecar-b")

    for name in control:
        got = _environment(services[name])
        for key in CONTROL_SETUP_KEYS:
            assert key in got, f"{layout_name}/{name}: missing {key} (Attempt 12 N26 / W3-K-F1)"
            assert got[key] == SETUP[key], (
                f"{layout_name}/{name}: {key}={got[key]!r}, want Setup value {SETUP[key]!r}"
            )

        if layout_name in DLP_LAYOUTS:
            assert got.get("DLP_ENGINE_INTERNAL_TOKEN") == SETUP["DLP_ENGINE_INTERNAL_TOKEN"], (
                f"{layout_name}/{name}: DLP_ENGINE_INTERNAL_TOKEN must match Setup"
            )
            assert (got.get("DLP_ENGINE_URL") or "").strip(), (
                f"{layout_name}/{name}: DLP_ENGINE_URL must be set for Community/HA DLP calls"
            )


def test_lab_ha_classify_sidecars_get_sku_keys_not_admin(layouts, env, setup_dotenv) -> None:
    """Classify sidecars need pack/SKU/RBI/appeal/id; they must not get ADMIN_USERNAME."""
    argv = dict(layouts)["lab-ha"]
    cfg = run_compose_config_in_temp_project(argv, env, dotenv=setup_dotenv)
    for name in ("sidecar-c", "sidecar-d"):
        assert name in cfg["services"], f"HA must render {name}"
        got = _environment(cfg["services"][name])
        for key in CLASSIFY_SETUP_KEYS:
            assert key in got, f"{name}: missing classify key {key}"
            assert got[key] == SETUP[key], f"{name}: {key}={got[key]!r}, want {SETUP[key]!r}"
        for forbidden in ("ADMIN_USERNAME", "ADMIN_PASSWORD_HASH", "ADMIN_TWO_STEP_SIGNIN", "CERT_ROTATOR_API_TOKEN"):
            assert forbidden not in got, f"{name}: must not receive {forbidden}"


def test_content_workers_never_get_admin_or_root_secrets(layouts, env, setup_dotenv) -> None:
    """F-131: content workers stay free of admin identity and the five sensitive keys."""
    failures: list[str] = []
    for layout_name, argv in layouts:
        cfg = run_compose_config_in_temp_project(argv, env, dotenv=setup_dotenv)
        for name in CONTENT_WORKERS:
            if name not in cfg["services"]:
                continue
            got = _environment(cfg["services"][name])
            for key in FORBIDDEN_ON_WORKERS:
                if key in got:
                    failures.append(f"{layout_name}/{name}: {key}={got[key]!r}")
    assert not failures, "content workers received admin/root secrets:\n" + "\n".join(failures)


def test_single_profile_sidecar_also_gets_setup_keys(env, setup_dotenv) -> None:
    """Developer single profile uses service ``sidecar``; same Setup keys must land there."""
    argv = [
        "docker",
        "compose",
        "--env-file",
        str(FIXTURE_ENV),
        "-f",
        "docker-compose.yml",
        "--profile",
        "single",
    ]
    cfg = run_compose_config_in_temp_project(argv, env, dotenv=setup_dotenv)
    got = _environment(cfg["services"]["sidecar"])
    for key in CONTROL_SETUP_KEYS:
        assert key in got, f"sidecar: missing {key}"
        assert got[key] == SETUP[key], f"sidecar: {key}={got[key]!r}, want {SETUP[key]!r}"
