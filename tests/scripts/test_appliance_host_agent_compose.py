"""Built appliance: sidecar-a uses the R1 host agent; Setup (not the agent) owns the network.

proof33 Lite run 4: /api/dashboard/disk-usage answered 503 "host agent not present on this
install" on a built appliance. compose/community/appliance-services.yml set
SWG_HOST_AGENT_PRESENT=0 (a14c4cd7, when images had no agent) although the same service mounts
amastan-agent's socket and token. That switched off every agent-backed feature (Health disk
card, Use new disk space, host-agent health).

Renders the compose the appliance really runs (``lib-community-compose.sh``) for Lite and
Community, and the lab HA layout, and checks the host-agent wiring of sidecar-a.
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
    build_compose_test_env,
    merged_pack_config,
    render_goblin_fixture_dir,
    run_compose_config,
)

_TRUE = ("1", "true", "yes")


def _environment(svc: dict) -> dict[str, str]:
    raw = svc.get("environment") or {}
    if isinstance(raw, list):
        return dict(item.split("=", 1) for item in raw if isinstance(item, str) and "=" in item)
    return {k: ("" if v is None else str(v)) for k, v in raw.items()}


def _flag(env: dict[str, str], key: str, default: str) -> bool:
    """How sidecar/app/config.py reads the flag (unset = its default)."""
    return env.get(key, default).strip().lower() in _TRUE


@pytest.fixture(scope="module")
def env() -> dict[str, str]:
    if not shutil.which("docker"):
        if REQUIRE:
            pytest.fail("AMASTAN_REQUIRE_LIVE=1 but docker is not on PATH: compose config cannot render")
        pytest.skip("docker CLI required for compose config")
    return build_compose_test_env(fixture_dir=render_goblin_fixture_dir())


@pytest.mark.parametrize("pack", ["lite", "community"])
def test_appliance_sidecar_a_uses_the_host_agent(env, pack: str) -> None:
    cfg = merged_pack_config(pack, env)
    svc = cfg["services"]["sidecar-a"]
    got = _environment(svc)

    # The agent is on: disk usage, grow, health go to amastan-agent.
    assert _flag(got, "SWG_HOST_AGENT_PRESENT", "1"), (
        f"{pack}/sidecar-a: SWG_HOST_AGENT_PRESENT={got.get('SWG_HOST_AGENT_PRESENT')!r} "
        "switches off every agent-backed feature (proof33: disk usage 503)"
    )
    assert got.get("SWG_HOST_AGENT_SOCKET") == "/run/amastan-agent/agent.sock"
    assert got.get("SWG_HOST_AGENT_TOKEN_FILE") == "/run/amastan-agent/token"
    mounts = {(v.get("source"), v.get("target"), bool(v.get("read_only"))) for v in svc.get("volumes", [])}
    assert ("/run/amastan-agent", "/run/amastan-agent", True) in mounts, mounts

    # Setup owns the network on the image: the setup gate never reads the agent for it,
    # so a missing or old agent can never turn into "setup required" (rc13).
    assert not _flag(got, "SWG_HOST_AGENT_NETWORK", "1"), (
        f"{pack}/sidecar-a: SWG_HOST_AGENT_NETWORK must be 0 (Setup owns the network)"
    )
    assert not _flag(got, "SWG_APPLIANCE_SETUP_GATE", "1"), f"{pack}/sidecar-a: setup gate must stay off"


def _lab_ha_argv() -> list[str]:
    text = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8")
    m = re.search(r"^HA_COMPOSE='(.*)'$", text, re.M)
    assert m, "HA_COMPOSE line not found in deploy-lab-appliance-ha.sh"
    return shlex.split(m.group(1))


def test_lab_ha_keeps_the_network_host_agent(env) -> None:
    """Lab HA runs the Python host-agent, which owns the network: unchanged defaults."""
    cfg = run_compose_config(_lab_ha_argv(), env)
    for name in ("sidecar-a", "sidecar-b"):
        got = _environment(cfg["services"][name])
        assert _flag(got, "SWG_HOST_AGENT_PRESENT", "1"), f"lab-ha/{name}"
        assert _flag(got, "SWG_HOST_AGENT_NETWORK", "1"), f"lab-ha/{name}"
