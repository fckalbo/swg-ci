"""W9-5 (CTO Q7): the PagerDuty key volume in real renders (docs/design/w9-5-chat-channels.md §6).

``docker compose config`` only (never ``up``), in a temporary project directory: the repository's
``.env`` and ``secrets/`` are never written. Docker is required: a host without it fails.

* Community standard (the Community pack argv, lab ``standard``) and HA (lab ``ha``): sidecar-a
  writes the key into the ``alertmanager_pagerduty`` volume; Alertmanager mounts it read-only with
  the PagerDuty template; a one-shot init owns the volume (no network, capabilities dropped but
  CHOWN/FOWNER); no published port is added; no other sidecar or service gets the volume.
* Lite (the Lite pack argv and lab ``lite``) renders none of it.
* Lite identity (ruling W9-5 P3-FOLD): the rendered Lite compose (the Lite pack argv and lab
  ``lite``), in the canonical form of ``_canonical``, has the sha256 measured on the base
  ``7439f2e0`` and on this branch (``LITE_SHA256``). A change that moves it fails here and names what
  to re-measure.
* After W9-1 (CTO ruling): with W9-1's overlay ``compose/overlays/mgmt-egress.yml`` (appended last by
  the live start paths after their host-firewall check) the mail engine's default route is the
  management egress bridge, with no egress state mount (W9-1: only the exporter reads it); without
  it the mail engine is off the bridge; the Lite pack with the overlay still has no mail engine.
* CTO Q13: the mail engine gets the box's own plane addresses (``SWG_MGMT_IP``, ``SWG_DATA_IP``) so its
  address check refuses them as destinations; Lite runs no mail engine.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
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
VOLUME = "alertmanager_pagerduty"
INIT = "alertmanager-pagerduty-init"
SIDECAR_DIR = "/var/lib/swg/alertmanager-pagerduty"
AM_DIR = "/etc/alertmanager/pagerduty"
AM_TPL = "/etc/alertmanager/alertmanager.pagerduty.yml.tpl"


@pytest.fixture(scope="module")
def base_env() -> dict[str, str]:
    assert shutil.which("docker"), "docker is required for the W9-5 render tests"
    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    env.update(PLANES)
    for key in ("SWG_DEPLOY_MODULES", "AMASTAN_MODULES_FILE", "SWG_PACK", "SWG_LAYOUT"):
        env.pop(key, None)
    return env


OVERLAY = "compose/overlays/mgmt-egress.yml"
EGRESS_NET = "mgmt-egress"


def _lab(layout: str, env: dict[str, str], tail: tuple[str, ...] = ()) -> dict[str, Any]:
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        argv = deploy_print_compose_argv(layout=layout)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return run_compose_config_in_temp_project([*argv, *tail], env)


def _pack(pack: str, env: dict[str, str], tail: tuple[str, ...] = ()) -> dict[str, Any]:
    e = dict(env)
    e.update(pack_sku_mem_limits(pack))
    return run_compose_config_in_temp_project([*compose_argv_with_env_file(appliance_pack_argv(pack, e)), *tail], e)


@pytest.fixture(scope="module")
def renders(base_env) -> dict[str, dict[str, Any]]:
    return {
        "community": _pack("community", base_env),
        "lab-standard": _lab("standard", base_env),
        "lab-ha": _lab("ha", base_env),
        "lite": _pack("lite", base_env),
        "lab-lite": _lab("lite", base_env),
    }


def _mounts(spec: dict[str, Any]) -> list[dict[str, Any]]:
    return [v for v in (spec or {}).get("volumes") or [] if isinstance(v, dict)]


def _users_of(merged: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for name, spec in (merged.get("services") or {}).items():
        hits = [m for m in _mounts(spec) if m.get("type") == "volume" and m.get("source") == VOLUME]
        if hits:
            out[name] = hits
    return out


@pytest.mark.parametrize("name", ["community", "lab-standard", "lab-ha"])
def test_community_standard_and_ha_wire_the_key_volume(renders, name: str) -> None:
    merged = renders[name]
    services = merged["services"]
    users = _users_of(merged)
    assert set(users) == {"sidecar-a", "alertmanager", INIT}, sorted(users)
    (sc,) = users["sidecar-a"]
    assert sc["target"] == SIDECAR_DIR and not sc.get("read_only")
    (am,) = users["alertmanager"]
    assert am["target"] == AM_DIR and am.get("read_only") is True
    tpl = [m for m in _mounts(services["alertmanager"]) if m.get("target") == AM_TPL]
    assert tpl and tpl[0].get("read_only") is True and tpl[0]["source"].endswith(
        "monitoring/alertmanager/alertmanager.pagerduty.yml.tpl")
    dep = (services["alertmanager"].get("depends_on") or {}).get(INIT) or {}
    assert dep.get("condition") == "service_completed_successfully"

    init = services[INIT]
    assert init.get("network_mode") == "none" and not init.get("ports")
    assert init.get("cap_drop") == ["ALL"] and sorted(init.get("cap_add") or []) == ["CHOWN", "FOWNER"]
    assert "no-new-privileges:true" in (init.get("security_opt") or [])
    assert init.get("restart") in ("no", None) and init.get("mem_limit")
    assert init["image"] == services["alertmanager"]["image"], "the init reuses the pinned Alertmanager image"
    assert VOLUME in (merged.get("volumes") or {})


@pytest.mark.parametrize("name", ["lite", "lab-lite"])
def test_lite_renders_none_of_it(renders, name: str) -> None:
    merged = renders[name]
    assert _users_of(merged) == {}
    assert INIT not in merged["services"]
    assert VOLUME not in (merged.get("volumes") or {})
    assert not [m for m in _mounts(merged["services"]["alertmanager"]) if m.get("target") == AM_TPL]


def _env_of(spec: dict[str, Any]) -> dict[str, str]:
    raw = (spec or {}).get("environment") or {}
    if isinstance(raw, list):
        return dict(item.split("=", 1) for item in raw if "=" in item)
    return {k: str(v) for k, v in raw.items()}


@pytest.mark.parametrize("name", ["community", "lab-standard", "lab-ha"])
def test_the_mail_engine_knows_the_box_own_addresses(renders, name: str) -> None:
    env = _env_of(renders[name]["services"]["mail-engine"])
    assert env.get("SWG_MGMT_IP") == PLANES["SWG_MGMT_IP"] and env.get("SWG_DATA_IP") == PLANES["SWG_DATA_IP"]


@pytest.mark.parametrize("name", ["lite", "lab-lite"])
def test_lite_runs_no_mail_engine(renders, name: str) -> None:
    assert "mail-engine" not in renders[name]["services"]


# sha256 of _canonical(render) for the two Lite argvs. Measured with docker compose LITE_COMPOSE_VERSION
# on base 72bb714a (this test copied there) and on feat/w9-5-chat-channels: identical (W9-5 changes no
# Lite render). Re-measured after W9-1 merged: its siem-exporter is on Lite, so the base moved from the
# 7439f2e0 values (lite 3a93c897..., lab-lite e9efdbe9...). Re-measure only for a change meant to alter
# Lite (Lite is frozen) or a compose upgrade.
LITE_SHA256 = {
    "lite": "5ec49d31599fbfb67f71334ee0cf0a33c69fe74e229c8405c8180e50c6ddfee3",
    "lab-lite": "680fac9ef5aa0e91cb2a0d506cc73f55ddd81387755f392f07d0cad8753c0c7d",
}
LITE_COMPOSE_VERSION = "5.8.1"
# Values the Goblin fixture draws fresh on every render (tokens, keys, secrets), and the temporary paths.
_VOLATILE_KEY = re.compile(r"^GOBLIN_[A-Z_]*(TOKEN|KEY|SECRET)$")
_TEMP_PROJECT = re.compile(r'[^"]*/compose-project-[^/"]+/[^/"]+')


def _canonical(merged: dict[str, Any], env: dict[str, str]) -> str:
    text = json.dumps(merged, sort_keys=True, separators=(",", ":"))
    text = _TEMP_PROJECT.sub("<PROJECT>", text).replace(str(ROOT), "<PROJECT>")
    text = text.replace(str(Path(env["GOBLIN_ENV_FILE"]).parent), "<FIXTURE>")
    for key in sorted(env):
        if _VOLATILE_KEY.match(key) and len(env[key]) >= 8:
            text = text.replace(json.dumps(env[key])[1:-1], f"<{key}>")
    return text


def _compose_version() -> str:
    out = subprocess.run(["docker", "compose", "version", "--short"], capture_output=True, text=True, check=False)
    return out.stdout.strip() or "unknown"


@pytest.mark.parametrize("name", ["lite", "lab-lite"])
def test_the_lite_render_is_the_measured_one(renders, base_env, name: str) -> None:
    got = hashlib.sha256(_canonical(renders[name], base_env).encode()).hexdigest()
    assert got == LITE_SHA256[name], (
        f"the rendered Lite compose ({name}) moved: sha256 {got}, pinned {LITE_SHA256[name]} "
        f"(docker compose {_compose_version()}, pinned with {LITE_COMPOSE_VERSION}). Lite is frozen: find the "
        "change in the shared base, compose/layout/lite.yml, compose/packs/lite-pack.yml or the Lite argv "
        "(lib-community-compose.sh, deploy-appliance.sh --layout lite). Only when it is meant (or compose was "
        "upgraded), re-measure both values on the base and the branch and update LITE_SHA256."
    )


@pytest.fixture(scope="module")
def egress_renders(base_env) -> dict[str, dict[str, Any]]:
    tail = ("-f", OVERLAY)
    return {
        "community": _pack("community", base_env, tail),
        "lab-standard": _lab("standard", base_env, tail),
        "lab-ha": _lab("ha", base_env, tail),
        "lite": _pack("lite", base_env, tail),
    }


def _nets(spec: dict[str, Any]) -> dict[str, Any]:
    nets = (spec or {}).get("networks") or {}
    return {n: (v or {}) for n, v in nets.items()} if isinstance(nets, dict) else {n: {} for n in nets}


@pytest.mark.parametrize("name", ["community", "lab-standard", "lab-ha"])
def test_with_the_overlay_the_mail_engine_leaves_by_the_management_egress(egress_renders, name: str) -> None:
    me = egress_renders[name]["services"]["mail-engine"]
    prio = {n: int(v.get("gw_priority") or 0) for n, v in _nets(me).items()}
    assert EGRESS_NET in prio and prio[EGRESS_NET] > max([p for n, p in prio.items() if n != EGRESS_NET], default=-1), prio
    assert not [m for m in _mounts(me) if str(m.get("source") or "").startswith("/run/amastan")]
    assert not me.get("ports"), "the mail engine publishes no port"


@pytest.mark.parametrize("name", ["community", "lab-standard", "lab-ha"])
def test_without_the_overlay_the_mail_engine_is_off_the_bridge(renders, name: str) -> None:
    me = renders[name]["services"]["mail-engine"]
    assert EGRESS_NET not in _nets(me)
    assert EGRESS_NET not in (renders[name].get("networks") or {})


def test_the_lite_pack_with_the_overlay_has_no_mail_engine(egress_renders) -> None:
    assert "mail-engine" not in egress_renders["lite"]["services"]
