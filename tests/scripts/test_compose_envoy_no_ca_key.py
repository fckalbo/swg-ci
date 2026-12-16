"""F-059: Envoy must not bind-mount the inspection CA private key (ca.key)."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))
sys.path.insert(0, str(Path(__file__).parent))

from compose_config_test import (  # noqa: E402
    appliance_pack_argv,
    build_compose_test_env,
    compose_argv_with_env_file,
    deploy_print_compose_argv,
    render_goblin_fixture_dir,
    run_compose_config,
)
from envoy_compose_guard import validate_envoy_service_volumes  # noqa: E402

HTTPS_OVERLAY = "compose/admin-ui-https.yml"
HAS_DOCKER = bool(shutil.which("docker"))
REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"


def _lab_ha_argv() -> list[str]:
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", text, re.M)
    assert m, "HA_COMPOSE line not found in deploy-lab-appliance-ha.sh"
    return shlex.split(m.group(1))


def _cases(env: dict[str, str]):
    https_env = dict(env, ADMIN_UI_SCHEME="https")
    yield "community http", compose_argv_with_env_file(appliance_pack_argv("community", env)), env, ("envoy-a",)
    yield "lite http", compose_argv_with_env_file(appliance_pack_argv("lite", env)), env, ("envoy-a",)
    yield "community https", compose_argv_with_env_file(appliance_pack_argv("community", https_env)), https_env, (
        "envoy-a",
    )
    yield "ha lab http", _lab_ha_argv(), env, ("envoy-a", "envoy-b")
    yield "ha lab https", [*_lab_ha_argv(), "-f", HTTPS_OVERLAY], https_env, ("envoy-a", "envoy-b")
    yield "standard http", deploy_print_compose_argv(layout="standard"), env, ("envoy-a",)
    yield "single", ["docker", "compose", "-p", "swg-single", "-f", "docker-compose.yml", "--profile", "single"], env, (
        "envoy",
    )


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    if not HAS_DOCKER:
        if REQUIRE:
            pytest.fail("AMASTAN_REQUIRE_LIVE=1 but docker is not on PATH: the F-059 compose render cannot run")
        pytest.skip("docker CLI required for compose config", allow_module_level=True)
    e = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    e.pop("ADMIN_UI_SCHEME", None)
    return e


@pytest.fixture(scope="module", params=list(_cases({})))
def rendered_case(request, env):
    label, argv, case_env, services = request.param
    merged = dict(env)
    merged.update(case_env)
    return label, run_compose_config(argv, merged), services


def test_envoy_mounts_never_include_ca_key(rendered_case):
    label, cfg, services = rendered_case
    for name in services:
        svc = cfg["services"][name]
        volumes = svc.get("volumes") or []
        errors = validate_envoy_service_volumes(volumes, service=name, layout=label)
        assert errors == [], "; ".join(errors)