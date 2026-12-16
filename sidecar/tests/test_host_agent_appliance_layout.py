"""Built appliance: the R1 host agent (amastan-agent) is present, Setup owns the network.

proof33 Lite run 4: GET /api/dashboard/disk-usage answered 503 "host agent not present on
this install" because compose/community/appliance-services.yml set SWG_HOST_AGENT_PRESENT=0
(a14c4cd7, from when images had no agent). That one flag both switched the agent off and kept
the setup gate from reading the agent's (non-existent) network state, so every agent-backed
feature (Health disk card, Use new disk space, host-agent health) was dead on every image.

These tests load sidecar-a's environment from the appliance compose file itself, so they pin
what a built appliance runs: the agent is used, and the setup gate still never blocks browsing,
whether the agent answers or not (rc13).
"""

from __future__ import annotations

import importlib
from pathlib import Path

import httpx
import pytest
import yaml

from sidecar.app import config as config_mod
from sidecar.app import host_agent_client as hac
from sidecar.app import metrics_api
from sidecar.app.appliance_setup import enforce_appliance_configured, invalidate_setup_cache, is_setup_required

ROOT = Path(__file__).resolve().parents[2]
APPLIANCE_SERVICES = ROOT / "compose/community/appliance-services.yml"

# Host-agent / setup-gate keys the sidecar reads; cleared first so the container's own env
# cannot leak into the appliance layout under test.
_KEYS = (
    "SWG_APPLIANCE_MODE",
    "SWG_HOST_AGENT_PRESENT",
    "SWG_HOST_AGENT_NETWORK",
    "SWG_HOST_AGENT_SOCKET",
    "SWG_HOST_AGENT_TOKEN",
    "SWG_HOST_AGENT_TOKEN_FILE",
    "SWG_APPLIANCE_SETUP_GATE",
    "SWG_APPLIANCE_SETUP_GATE_STRICT",
)

AGENT_REPORT = {
    "source": "host",
    "measured_at": "2026-12-16T10:00:00Z",
    "volumes": [
        {"name": "root", "mount": "/", "total_bytes": 10, "used_bytes": 3, "avail_bytes": 7, "used_percent": 30},
    ],
    "total_bytes": 10,
    "used_bytes": 3,
    "used_percent": 30,
    "by_category": {"logs": 1},
    "grow": {"running": False},
}


class _ComposeLoader(yaml.SafeLoader):
    """Compose merge tags (``!override``, ``!reset``) load as their plain value."""


def _compose_tag(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _compose_tag)


def _appliance_sidecar_env() -> dict[str, str]:
    """sidecar-a's host-agent / setup-gate environment as the appliance compose sets it."""
    doc = yaml.load(APPLIANCE_SERVICES.read_text(encoding="utf-8"), Loader=_ComposeLoader)  # noqa: S506
    raw = doc["services"]["sidecar-a"]["environment"]
    items = raw if isinstance(raw, list) else [f"{k}={v}" for k, v in raw.items()]
    out: dict[str, str] = {}
    for item in items:
        key, _, value = str(item).partition("=")
        if key in _KEYS:
            assert "${" not in value, f"{key} is interpolated ({value}); resolve it in the test"
            out[key] = value
    return out


@pytest.fixture
def appliance(tmp_path):
    """Reload config with the appliance's sidecar-a env; yield a MonkeyPatch for the test."""
    env = _appliance_sidecar_env()
    mp = pytest.MonkeyPatch()
    try:
        for key in _KEYS:
            mp.delenv(key, raising=False)
        for key, value in env.items():
            mp.setenv(key, value)
        # The built image's stack .env (scripts/release/lib-export-compose-env.sh).
        mp.setenv("SWG_APPLIANCE_MODE", "1")
        importlib.reload(config_mod)
        invalidate_setup_cache()
        # The compose socket path does not exist here; requests go to a fake agent instead.
        token = tmp_path / "token"
        token.write_text("boot-token\n", encoding="utf-8")
        mp.setattr(config_mod, "SWG_HOST_AGENT_TOKEN_FILE", str(token))
        yield mp
    finally:
        mp.undo()
        importlib.reload(config_mod)
        invalidate_setup_cache()


def _fake_agent(mp: pytest.MonkeyPatch, routes: dict[tuple[str, str], httpx.Response] | None):
    """Route host-agent UDS calls to a fake R1 agent. ``routes=None`` = socket absent."""
    seen: list[tuple[str, str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.headers.get("X-SWG-Host-Agent-Token")))
        if routes is None:
            raise httpx.ConnectError("[Errno 2] No such file or directory", request=request)
        resp = routes.get((request.method, request.url.path))
        # The R1 agent has no network API: anything unrouted is a 404, like its mux.
        return resp if resp is not None else httpx.Response(404, text="404 page not found")

    mp.setattr(hac, "_uds_transport", lambda: httpx.MockTransport(handler))
    return seen


@pytest.mark.asyncio
async def test_disk_usage_uses_the_agent_on_the_appliance_layout(appliance) -> None:
    """proof33 Lite run 4: the Health disk card must come from amastan-agent, not a 503."""
    assert config_mod.SWG_HOST_AGENT_SOCKET == "/run/amastan-agent/agent.sock"
    seen = _fake_agent(appliance, {("GET", "/v1/disk/usage"): httpx.Response(200, json=AGENT_REPORT)})

    out = await metrics_api.dashboard_disk_usage(principal=object())

    assert out["source"] == "host" and out["volumes"] == AGENT_REPORT["volumes"]
    assert seen == [("GET", "/v1/disk/usage", "boot-token")]


@pytest.mark.asyncio
async def test_agent_present_and_setup_done_never_blocks(appliance) -> None:
    """Agent answers (health 200, no network API) + Setup finished: no block, even with the
    gate forced on and strict; the network is CONFIGURED and the agent is never asked for it."""
    appliance.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE", True)
    appliance.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE_STRICT", True)
    seen = _fake_agent(appliance, {("GET", "/health"): httpx.Response(200, json={"ok": True})})

    await enforce_appliance_configured()  # must not raise
    assert await is_setup_required() is False
    st = await hac.fetch_network_status()
    assert st.state == "CONFIGURED" and st.setup_required is False

    health, _ms, _detail = await hac.probe_host_agent_health()
    assert health == "healthy"
    assert not [p for _m, p, _t in seen if p.startswith("/v1/network")], seen


@pytest.mark.asyncio
async def test_agent_unreachable_never_blocks_browsing(appliance) -> None:
    """rc13: an unreachable agent must not read as "setup required" on the appliance, even
    with the gate forced on and strict. Health still says honestly that the agent is down."""
    appliance.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE", True)
    appliance.setattr(config_mod, "SWG_APPLIANCE_SETUP_GATE_STRICT", True)
    _fake_agent(appliance, None)

    await enforce_appliance_configured()  # must not raise
    assert await is_setup_required() is False

    health, _ms, _detail = await hac.probe_host_agent_health()
    assert health == "unhealthy"
