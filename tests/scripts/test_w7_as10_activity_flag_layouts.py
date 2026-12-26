"""W7 AS-10 DV-T01: the endpoint activity install flag in every live layout (design
reports/w7-endpoint-activity-plan.md §3.8 switch 1, §3.10 "HA").

``AMASTAN_ACTIVITY_SENSOR_ALLOWED`` (read by ``sidecar/app/config.py``, AS-1) is set at install, in the
stack ``.env`` that compose reads on every start path (deploy, reboot recovery, amastan-stack-up). The
console never sets it. Each render below is the real argv of that layout, rendered with
``docker compose config`` in a temporary project (never ``up``; the repository's ``.env`` and
``secrets/`` are never written). Docker's CLI is required: without it these tests fail, never skip.

* Community pack, lab ``standard`` (Business) and lab ``ha`` (Company): every sidecar the render runs
  carries the flag, ``0`` by default and ``1`` when the installer sets it, the same value in each, and
  nothing but the sidecars carries it.
* The flag changes nothing else: with it on, every service is defined as with it off apart from that
  one environment line, so no port is published and no address is bound (planes stay as they are).
* Lite is frozen (W9-5 LITE-PIN, W9-6-LITE): the Lite pack and lab ``lite`` render no flag, on or off.
  Their byte identity with the base is ``test_w9_5_pagerduty_compose.py::test_the_lite_render_is_the_bases``.
  A Lite box therefore reads the config default, off.
* Update bundle: the compose module that carries the flag ships with an update (W9 UPDATE-COMPOSE), or
  an updated box would be told by lib-modules.sh to read a file it does not have.
"""

from __future__ import annotations

import json
import os
import re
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

FLAG = "AMASTAN_ACTIVITY_SENSOR_ALLOWED"
MODULE = "compose/modules/activity-sensor-env.yml"
SIDECAR = re.compile(r"^sidecar-[a-z]$")
PLANES = {"SWG_MGMT_IP": "192.0.2.10", "SWG_DATA_IP": "192.0.2.11"}
LIVE = ("community", "lab-standard", "lab-ha")
LITE = ("lite", "lab-lite")
# The sidecars each live layout runs (HA: four; Standard and Community: one).
EXPECTED_SIDECARS = {
    "community": {"sidecar-a"},
    "lab-standard": {"sidecar-a"},
    "lab-ha": {"sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"},
}


@pytest.fixture(scope="module")
def base_env() -> dict[str, str]:
    assert shutil.which("docker"), "docker CLI is required for the AS-10 render tests (docker compose config)"
    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    env.update(PLANES)
    for key in (FLAG, "SWG_DEPLOY_MODULES", "AMASTAN_MODULES_FILE", "SWG_PACK", "SWG_LAYOUT"):
        env.pop(key, None)
    return env


def _with(env: dict[str, str], **extra: str) -> dict[str, str]:
    out = dict(env)
    out.update(extra)
    return out


def _lab(layout: str, env: dict[str, str]) -> dict[str, Any]:
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        argv = deploy_print_compose_argv(layout=layout)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return run_compose_config_in_temp_project(argv, env)


def _pack(pack: str, env: dict[str, str]) -> dict[str, Any]:
    e = dict(env)
    e.update(pack_sku_mem_limits(pack))
    return run_compose_config_in_temp_project(compose_argv_with_env_file(appliance_pack_argv(pack, e)), e)


def _render(name: str, env: dict[str, str]) -> dict[str, Any]:
    if name in ("community", "lite"):
        return _pack(name, env)
    return _lab(name.removeprefix("lab-"), env)


_PROJECT = re.compile(r"compose-project-[A-Za-z0-9_]+")


def _services(merged: dict[str, Any]) -> dict[str, Any]:
    """Services with the temporary project directory replaced by one name (one per render)."""
    text = _PROJECT.sub("compose-project-X", json.dumps(merged.get("services") or {}, sort_keys=True))
    return json.loads(text)


def _env_of(spec: dict[str, Any]) -> dict[str, str]:
    raw = (spec or {}).get("environment") or {}
    if isinstance(raw, list):
        return dict(item.split("=", 1) for item in raw if "=" in item)
    return {k: "" if v is None else str(v) for k, v in raw.items()}


def _without_flag(spec: dict[str, Any]) -> dict[str, Any]:
    spec = dict(spec or {})
    env = _env_of(spec)
    env.pop(FLAG, None)
    spec["environment"] = env
    return spec


def _carriers(services: dict[str, Any]) -> dict[str, str]:
    return {n: _env_of(s)[FLAG] for n, s in services.items() if FLAG in _env_of(s)}


@pytest.fixture(scope="module")
def renders(base_env) -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
    """(off, on) services per layout: off = the installer left the flag out, on = it wrote 1."""
    out = {}
    for name in (*LIVE, *LITE):
        out[name] = (_services(_render(name, base_env)), _services(_render(name, _with(base_env, **{FLAG: "1"}))))
    return out


@pytest.mark.parametrize("name", LIVE)
def test_every_sidecar_gets_the_flag_off_by_default(renders, name: str) -> None:
    off, _on = renders[name]
    sidecars = {n for n in off if SIDECAR.match(n)}
    assert sidecars == EXPECTED_SIDECARS[name], f"{name}: the render runs sidecars {sorted(sidecars)}"
    got = _carriers(off)
    assert got == {n: "0" for n in sidecars}, (
        f"{name}: without the install flag every sidecar must read {FLAG}=0, and only the sidecars carry it; got {got}"
    )


@pytest.mark.parametrize("name", LIVE)
def test_the_installer_turns_it_on_in_every_sidecar_alike(renders, name: str) -> None:
    _off, on = renders[name]
    sidecars = {n for n in on if SIDECAR.match(n)}
    got = _carriers(on)
    assert got == {n: "1" for n in sidecars}, f"{name}: with {FLAG}=1 in the stack .env, got {got}"


@pytest.mark.parametrize("name", LIVE)
def test_the_flag_changes_nothing_else(renders, name: str) -> None:
    off, on = renders[name]
    assert set(on) == set(off), f"{name}: the flag added or removed services {sorted(set(on) ^ set(off))}"
    for svc, spec in off.items():
        assert _without_flag(on[svc]) == _without_flag(spec), f"{name}: {svc} changed with the flag beyond {FLAG}"


@pytest.mark.parametrize("name", LIVE)
def test_no_published_port_binds_a_wildcard(renders, name: str) -> None:
    for services in renders[name]:
        for svc, spec in services.items():
            for p in (spec or {}).get("ports") or []:
                if isinstance(p, dict) and p.get("published"):
                    host_ip = str(p.get("host_ip") or "")
                    assert host_ip and host_ip not in ("0.0.0.0", "::"), f"{name}: {svc} publishes {p} on all addresses"


@pytest.mark.parametrize("name", LITE)
def test_lite_renders_no_flag_on_or_off(renders, name: str) -> None:
    for services in renders[name]:
        assert any(SIDECAR.match(n) for n in services), f"{name}: render has no sidecar: {sorted(services)}"
        got = _carriers(services)
        assert got == {}, f"Lite is frozen: {name} renders {FLAG} {got}"


def test_the_update_ships_the_flag_module() -> None:
    from test_w9_update_compose_set import _config_paths

    assert (ROOT / MODULE).is_file(), f"{MODULE} is missing"
    assert MODULE in set(_config_paths()), f"the update bundle does not ship {MODULE} (W9 UPDATE-COMPOSE)"
    allow = [ln.strip() for ln in (ROOT / "packaging/image/amastan-source-paths.txt").read_text().splitlines()]
    assert any(MODULE == e or (e.endswith("/") and MODULE.startswith(e)) for e in allow if e and not e.startswith("#"))


LITE_LINE = "The activity sensor is not available on Lite images in this release."


def test_the_texts_never_offer_the_sensor_on_lite() -> None:
    """CTO ruling W7 AS-10 Q1: Lite stays frozen for W7. The operator texts this change wrote say the
    sensor is not available on Lite (the release-note line), and none says Lite can turn it on."""
    example = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    at = [i for i, ln in enumerate(example) if ln.startswith(f"# {FLAG}=")]
    assert len(at) == 1, f".env.example must document {FLAG} once (commented): lines {at}"
    block = " ".join(ln.lstrip("#").strip() for ln in example[at[0] : at[0] + 4] if ln.startswith("#"))
    assert LITE_LINE in block, f".env.example {FLAG} note must say: {LITE_LINE!r}; got {block!r}"
    module = (ROOT / MODULE).read_text(encoding="utf-8")
    readme = (ROOT / "scripts/pilot/SWG-Agent-Windows-README.txt").read_text(encoding="utf-8")
    for name, text in ((".env.example", block), (MODULE, module), ("SWG-Agent-Windows-README.txt", readme)):
        flat = " ".join(text.split()).lower()
        assert not re.search(r"lite[^.]*\b(can|may) (turn|switch) (it|the sensor|activity)[^.]* on", flat), (
            f"{name} says Lite can turn the activity sensor on"
        )
