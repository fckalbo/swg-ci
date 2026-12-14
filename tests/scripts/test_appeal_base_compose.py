"""Every appliance layout's sidecars get an appeal address a staff browser can reach.

The block page's appeal form and the warning page's "Continue anyway" post to
``{APPEAL_BASE_URL}/appeal``. Nothing set it on a new appliance and the compose default was
``http://127.0.0.1``: a browser keeps loopback off its proxy, so both forms posted to the staff
PC. The appliance sidecars now default to the data address
(``${APPEAL_BASE_URL:-http://${SWG_DATA_IP:-127.0.0.1}}``), and the stack start exports the
same value (tests/scripts/test_appeal_base_url.py).

Real ``docker compose config`` renders, in a temporary project directory: nothing is written
in the checkout. The data address is the fixture's TEST-NET one. This module needs the docker
CLI and skips as a whole without it; the scan of the compose files that needs no Docker
(no loopback-only default) is in test_appeal_base_url.py, which always runs.
"""

from __future__ import annotations

import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest

if not shutil.which("docker"):
    pytest.skip("docker CLI required for compose config", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import (  # noqa: E402
    FIXTURE_ENV,
    appliance_pack_argv,
    build_compose_test_env,
    compose_argv_with_env_file,
    deploy_print_compose_argv,
    merge_env_file,
    render_goblin_fixture_dir,
    run_compose_config_in_temp_project,
)

DATA = merge_env_file(FIXTURE_ENV)["SWG_DATA_IP"]
SIDECAR = re.compile(r"^sidecar-[a-z]$")          # the appliance sidecars: control (a, b) and classify (c, d)
GATEWAY = "https://swg-gw.corp.example.com"


def _lab_ha_argv() -> list[str]:
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", text, re.M)
    assert m, "HA_COMPOSE line not found in deploy-lab-appliance-ha.sh"
    return shlex.split(m.group(1))


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    e = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    # Nothing under test may come from the shell this test runs in.
    for key in ("APPEAL_BASE_URL", "APPEAL_BYPASS_HOST"):
        e.pop(key, None)
    # The Goblin fixture carries a data address of its own; the environment wins over --env-file,
    # so every layout is rendered with this one.
    e["SWG_DATA_IP"] = DATA
    return e


def _layouts(env: dict[str, str]):
    """(name, argv) of every layout an appliance runs: the two packs Setup installs (the argv
    of amastan-stack-up), the lab's HA stack, and the deploy script's Lite and Standard."""
    yield "community pack", compose_argv_with_env_file(appliance_pack_argv("community", env))
    yield "lite pack", compose_argv_with_env_file(appliance_pack_argv("lite", env))
    yield "ha lab", _lab_ha_argv()
    yield "standard", deploy_print_compose_argv(layout="standard")
    yield "lite", deploy_print_compose_argv(layout="lite", pack="lite")


def _environment(svc: dict) -> dict[str, str]:
    raw = svc.get("environment") or {}
    if isinstance(raw, list):
        return dict(item.split("=", 1) for item in raw if isinstance(item, str) and "=" in item)
    return {k: ("" if v is None else str(v)) for k, v in raw.items()}


def _appeal_bases(argv: list[str], env: dict[str, str], dotenv: str = "") -> dict[str, str]:
    cfg = run_compose_config_in_temp_project(argv, env, dotenv=dotenv)
    found = {name: _environment(svc).get("APPEAL_BASE_URL", "<absent>")
             for name, svc in cfg["services"].items() if SIDECAR.match(name)}  # fmt: skip
    assert "sidecar-a" in found, f"no sidecar-a in the render: {sorted(cfg['services'])}"
    return found


@pytest.fixture(scope="module")
def layouts(env) -> list[tuple[str, list[str]]]:
    return list(_layouts(env))


def test_every_appliance_sidecar_gets_the_data_address_when_nothing_is_set(layouts, env):
    seen = {}
    for name, argv in layouts:
        bases = _appeal_bases(argv, env)
        seen[name] = sorted(bases)
        assert set(bases.values()) == {f"http://{DATA}"}, f"{name}: {bases}"
    # The HA layout has the classify sidecars too: they build the block page as well.
    assert seen["ha lab"] == ["sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"], seen


def test_an_explicit_gateway_is_kept_in_every_layout(layouts, env):
    for name, argv in layouts:
        bases = _appeal_bases(argv, dict(env, APPEAL_BASE_URL=GATEWAY))
        assert set(bases.values()) == {GATEWAY}, f"{name}: {bases}"


def test_the_value_the_stack_start_exports_wins_over_a_loopback_line_in_the_stack_dotenv(env, tmp_path):
    """prep_appeal_base_url replaces a loopback value by exporting the derived one: the environment
    must win over the stack .env in the compose render, for interpolation and for env_file."""
    stack_env = tmp_path / "stack.env"
    stack_env.write_text(FIXTURE_ENV.read_text(encoding="utf-8") + "\nAPPEAL_BASE_URL=http://127.0.0.1\n", encoding="utf-8")
    argv = compose_argv_with_env_file(appliance_pack_argv("community", env), stack_env)
    loopback_line = "APPEAL_BASE_URL=http://127.0.0.1\n"
    # Without the stack start: compose alone keeps the loopback line (so the start must replace it).
    assert set(_appeal_bases(argv, env, dotenv=loopback_line).values()) == {"http://127.0.0.1"}
    exported = dict(env, APPEAL_BASE_URL=f"http://{DATA}")
    assert set(_appeal_bases(argv, exported, dotenv=loopback_line).values()) == {f"http://{DATA}"}


def test_the_developer_single_profile_keeps_its_loopback_address(env):
    """One machine, browser and proxy together, Envoy on host port 8080: loopback is right there,
    also when the environment happens to carry a data address."""
    argv = ["docker", "compose", "--env-file", str(FIXTURE_ENV), "-f", "docker-compose.yml", "--profile", "single"]
    cfg = run_compose_config_in_temp_project(argv, env)
    assert _environment(cfg["services"]["sidecar"])["APPEAL_BASE_URL"] == "http://127.0.0.1:8080"
