"""CTO RULING #13 COMPOSE: every sidecar a shipped layout starts runs as production with /metrics
behind auth, by default.

``docker-compose.yml`` set ``ENVIRONMENT`` and ``METRICS_REQUIRE_AUTH`` on sidecar-a and sidecar-b,
but only ``ENVIRONMENT`` on sidecar-c and sidecar-d (the HA layout starts all four).

Read from the rendered compose of each shipped layout and pack (not from the file text), with
neither variable set by the caller, so the value is the compose default:

- the appliance packs, as Setup and the update build them (``scripts/release/lib-community-compose.sh``,
  through ``appliance_pack_argv``): ``lite`` and ``community``;
- the lab layouts of ``scripts/appliance/deploy-appliance.sh --print-compose``: ``lite``, ``standard``
  and ``ha`` (``ha`` is the one that starts sidecar-c and sidecar-d).
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import (  # noqa: E402
    appliance_pack_argv,
    build_compose_test_env,
    compose_argv_with_env_file,
    deploy_print_compose_argv,
    pack_sku_mem_limits,
    render_goblin_fixture_dir,
    run_compose_config_in_temp_project,
)

SHIPPED_SIDECARS = frozenset({"sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"})
# Not shipped: the `single` profile `sidecar` (docker-compose.yml, `profiles: ["single"]`). No shipped
# argv passes `--profile single`: Setup and the update take theirs from lib-community-compose.sh
# (`--profile appliance --profile ha-redundant`, via appliance-cli internal/stackenv/compose.go), and
# deploy-appliance.sh's layouts use `--profile appliance` (+ `ha`, `ha-redundant`, `email`). Only the
# legacy eval script scripts/appliance/upgrade-appliance.sh:9 does (archived eval compose).
NOT_SHIPPED = {"sidecar": "profile `single`, started by no shipped compose argv"}
UNSET = ("ENVIRONMENT", "METRICS_REQUIRE_AUTH")
PLANES = {"SWG_MGMT_IP": "192.0.2.10", "SWG_DATA_IP": "192.0.2.11"}


@pytest.fixture(scope="module")
def base_env() -> dict[str, str]:
    assert shutil.which("docker"), "docker is required for the compose render (missing fails, never skips)"
    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    env.update(PLANES)
    for key in (*UNSET, "SWG_DEPLOY_MODULES", "AMASTAN_MODULES_FILE", "SWG_PACK", "SWG_LAYOUT"):
        env.pop(key, None)
    return env


def _pack(pack: str, env: dict[str, str]) -> dict:
    pack_env = {**env, **pack_sku_mem_limits(pack)}
    return run_compose_config_in_temp_project(compose_argv_with_env_file(appliance_pack_argv(pack, pack_env)), pack_env)


def _layout(layout: str, env: dict[str, str]) -> dict:
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        argv = deploy_print_compose_argv(layout=layout)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return run_compose_config_in_temp_project(argv, env)


RENDERS = {
    "pack lite": lambda env: _pack("lite", env),
    "pack community": lambda env: _pack("community", env),
    "layout lite": lambda env: _layout("lite", env),
    "layout standard": lambda env: _layout("standard", env),
    "layout ha": lambda env: _layout("ha", env),
}


@pytest.fixture(scope="module")
def rendered(base_env: dict[str, str]) -> dict[str, dict]:
    return {name: render(base_env) for name, render in RENDERS.items()}


def _sidecars(merged: dict) -> dict[str, dict]:
    return {k: v for k, v in merged.get("services", {}).items() if k == "sidecar" or k.startswith("sidecar-")}


def test_the_unshipped_sidecar_is_only_in_the_single_profile() -> None:
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    for name in NOT_SHIPPED:
        assert services[name].get("profiles") == ["single"], f"{name}: {services[name].get('profiles')}"


def test_the_renders_cover_every_shipped_sidecar(rendered: dict[str, dict]) -> None:
    seen = set().union(*(_sidecars(m) for m in rendered.values()))
    assert seen >= SHIPPED_SIDECARS, f"not rendered by any shipped layout: {sorted(SHIPPED_SIDECARS - seen)}"


@pytest.mark.parametrize("render", sorted(RENDERS))
def test_no_shipped_layout_starts_an_unlisted_sidecar(rendered: dict[str, dict], render: str) -> None:
    names = set(_sidecars(rendered[render]))
    for name, why in NOT_SHIPPED.items():
        assert name not in names, f"{render} starts {name} ({why})"
    assert names <= SHIPPED_SIDECARS, f"{render}: unknown sidecar services {sorted(names - SHIPPED_SIDECARS)}"


@pytest.mark.parametrize("render", sorted(RENDERS))
def test_every_shipped_sidecar_defaults_to_production_and_metrics_auth(rendered: dict[str, dict], render: str) -> None:
    bad = {}
    for name, svc in sorted(_sidecars(rendered[render]).items()):
        env = svc.get("environment") or {}
        got = {"ENVIRONMENT": env.get("ENVIRONMENT"), "METRICS_REQUIRE_AUTH": env.get("METRICS_REQUIRE_AUTH")}
        if got != {"ENVIRONMENT": "production", "METRICS_REQUIRE_AUTH": "true"}:
            bad[name] = got
    assert not bad, f"{render}: {bad}"


def test_the_env_example_requires_metrics_auth() -> None:
    """RULING (CTO) W9 FOLLOW-UPS: production refuses METRICS_REQUIRE_AUTH=false
    (sidecar/app/config.py), so a copied .env.example must not carry it."""
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    values = [ln.split("=", 1)[1].strip() for ln in lines if ln.startswith("METRICS_REQUIRE_AUTH=")]
    assert values == ["true"], f".env.example METRICS_REQUIRE_AUTH: {values}"
