"""W8 slice 2 (CTO W8 LEAD Q2, Q5): the console switch's shipped default in every real layout render.

``docker compose config`` only (never ``up``), in a temporary project directory, with the helpers of
the W9-5 render tests. Docker is required: a host without it fails.

Each render gets the deploy environment the box really has: the pack renders the SKU file's
``SWG_LAYOUT`` / ``SWG_PACK`` (config/sku/*.env, which Setup apply passes to compose), the lab renders
``SWG_LAYOUT=<layout>`` (deploy-appliance.sh exports it). The pack each sidecar sees is decided by the
sidecar's own rule, ``modules.registry_loader.current_pack`` (loaded from its file), as the switch does.

* Community (the Community pack argv; layout ``lite`` with ``SWG_PACK=community``), lab Standard and
  lab HA: no control sidecar turns the W8 console on (``SWG_CONSOLE_W8`` absent or ``0``), none is on
  the Lite pack, and the render has the Redis that holds the runtime setting.
* Lite (the Lite pack argv and lab ``lite``) is frozen: every sidecar is on the Lite pack (the switch
  ignores the stored value and refuses the PUT there) and none turns the console on.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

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

PLANES = {"SWG_MGMT_IP": "192.0.2.10", "SWG_DATA_IP": "192.0.2.11"}
FLAG = "SWG_CONSOLE_W8"
NOT_LITE = ("community", "lab-standard", "lab-ha")
LITE = ("lite", "lab-lite")


def _sku(pack: str) -> dict[str, str]:
    """SWG_LAYOUT and SWG_PACK from the pack's SKU file (lib-community-compose.sh sources it)."""
    name = {"lite": "community-lite.env", "community": "community.env"}[pack]
    out: dict[str, str] = {}
    for line in (ROOT / "config/sku" / name).read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        if key.strip() in ("SWG_LAYOUT", "SWG_PACK"):
            out[key.strip()] = value.strip()
    assert set(out) == {"SWG_LAYOUT", "SWG_PACK"}, f"config/sku/{name}: {out}"
    return out


def _lab(layout: str, env: dict[str, str]) -> dict[str, Any]:
    env = {**env, "SWG_LAYOUT": layout}
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        argv = deploy_print_compose_argv(layout=layout)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return run_compose_config_in_temp_project(list(argv), env)


def _pack(pack: str, env: dict[str, str]) -> dict[str, Any]:
    e = dict(env)
    e.update(_sku(pack))
    e.update(pack_sku_mem_limits(pack))
    return run_compose_config_in_temp_project(list(compose_argv_with_env_file(appliance_pack_argv(pack, e))), e)


@pytest.fixture(scope="module")
def renders() -> dict[str, dict[str, Any]]:
    assert shutil.which("docker"), "docker is required for the W8 switch render tests"
    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    env.update(PLANES)
    for key in ("SWG_DEPLOY_MODULES", "AMASTAN_MODULES_FILE", "SWG_PACK", "SWG_LAYOUT", FLAG):
        env.pop(key, None)
    return {
        "community": _pack("community", env),
        "lab-standard": _lab("standard", env),
        "lab-ha": _lab("ha", env),
        "lite": _pack("lite", env),
        "lab-lite": _lab("lite", env),
    }


def _load_current_pack():
    path = ROOT / "sidecar/app/modules/registry_loader.py"
    spec = importlib.util.spec_from_file_location("w8_registry_loader", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod.current_pack


def _pack_of(env: dict[str, str]) -> str | None:
    """The sidecar's own pack rule, applied to this sidecar's rendered environment."""
    current_pack = _load_current_pack()
    saved = {k: os.environ.get(k) for k in ("SWG_LAYOUT", "SWG_PACK")}
    try:
        for k in saved:
            os.environ.pop(k, None)
            if env.get(k):
                os.environ[k] = env[k]
        return current_pack()
    finally:
        for k, v in saved.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v


def _env(spec: dict[str, Any]) -> dict[str, str]:
    raw = (spec or {}).get("environment") or {}
    if isinstance(raw, list):
        out: dict[str, str] = {}
        for item in raw:
            k, _, v = str(item).partition("=")
            out[k] = v
        return out
    return {str(k): "" if v is None else str(v) for k, v in raw.items()}


def _sidecars(render: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Control sidecars: the services that run the sidecar app (``sidecar``, ``sidecar-a`` ...)."""
    services = render.get("services") or {}
    return {name: _env(spec) for name, spec in services.items() if name == "sidecar" or name.startswith("sidecar-")}


@pytest.mark.parametrize("name", NOT_LITE + LITE)
def test_no_layout_ships_the_console_on(renders, name: str) -> None:
    sidecars = _sidecars(renders[name])
    assert sidecars, f"{name}: no sidecar service in the render"
    on = {svc: env[FLAG] for svc, env in sidecars.items() if env.get(FLAG, "0").strip() not in ("", "0")}
    assert on == {}, f"{name}: the W8 console must ship off ({FLAG} absent or 0): {on}"


@pytest.mark.parametrize("name", NOT_LITE)
def test_the_switch_is_available_outside_lite(renders, name: str) -> None:
    sidecars = _sidecars(renders[name])
    lite = {svc: (env.get("SWG_LAYOUT"), env.get("SWG_PACK")) for svc, env in sidecars.items() if _pack_of(env) == "lite"}
    assert lite == {}, f"{name}: sidecars on the Lite pack would refuse the switch: {lite}"
    redis = [svc for svc in (renders[name].get("services") or {}) if svc == "redis" or svc.startswith("redis-")]
    assert redis, f"{name}: no Redis service, so the runtime switch could not be stored"


@pytest.mark.parametrize("name", LITE)
def test_lite_sidecars_are_on_the_lite_pack(renders, name: str) -> None:
    sidecars = _sidecars(renders[name])
    assert sidecars, f"{name}: no sidecar service in the render"
    other = {svc: (env.get("SWG_LAYOUT"), env.get("SWG_PACK")) for svc, env in sidecars.items() if _pack_of(env) != "lite"}
    assert other == {}, f"{name}: every Lite sidecar must be on the Lite pack (current_pack): {other}"
