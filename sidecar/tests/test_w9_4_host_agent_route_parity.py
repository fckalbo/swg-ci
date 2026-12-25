"""W9-4 ruling R3: both host agents serve the W9-4 routes the sidecar calls, so they cannot drift.

The sidecar reaches the host through whichever agent the layout runs: the lab/HA Python agent
(``host-agent/swg_host_agent/app.py``, socket ``/run/ai-swg/host-agent.sock``) or the packed
appliance's Go agent (``appliance-cli/internal/agent``, socket ``/run/amastan-agent/agent.sock``,
``compose/community/appliance-services.yml``). The W9-4 routes (broker apply, broker Test,
management egress state) must be the same set, with the same methods, in both, and equal to what
the sidecar calls. Static read of both sources: no agent is started.
"""

from __future__ import annotations

import re
from pathlib import Path

from sidecar.app import admin_keycloak_broker as broker
from sidecar.app.directory_sync import reachability

ROOT = Path(__file__).resolve().parents[2]
PY_AGENT = ROOT / "host-agent" / "swg_host_agent" / "app.py"
GO_AGENT = ROOT / "appliance-cli" / "internal" / "agent" / "agent.go"

W9_4_PATHS = re.compile(r"^/v1/(priv/keycloak-broker-[a-z]+|net/mgmt-egress)$")


def _python_routes() -> set[tuple[str, str]]:
    text = PY_AGENT.read_text(encoding="utf-8")
    return {(m.upper(), p) for m, p in re.findall(r'@app\.(get|post|put|delete)\("([^"]+)"', text)}


def _go_routes() -> set[tuple[str, str]]:
    text = GO_AGENT.read_text(encoding="utf-8")
    return {(m, p) for m, p in re.findall(r'mux\.HandleFunc\("([A-Z]+) (/[^"]+)"', text)}


def _w9_4(routes: set[tuple[str, str]]) -> set[tuple[str, str]]:
    return {r for r in routes if W9_4_PATHS.match(r[1])}


SIDECAR_CALLS = {
    ("POST", broker.APPLY_PATH),
    ("POST", broker.TEST_PATH),
    ("GET", reachability.EGRESS_STATE_PATH),
}


def test_the_route_readers_see_routes() -> None:
    """Guard the parsers themselves: a broken regex would make the parity check pass on nothing."""
    assert ("POST", "/v1/priv/grow-root") in _python_routes()
    assert ("POST", "/v1/priv/grow-root") in _go_routes()


def test_sidecar_calls_are_the_w9_4_set() -> None:
    assert _w9_4(SIDECAR_CALLS) == SIDECAR_CALLS and len(SIDECAR_CALLS) == 3


def test_python_agent_serves_exactly_the_sidecar_calls() -> None:
    assert _w9_4(_python_routes()) == SIDECAR_CALLS


def test_go_agent_serves_exactly_the_sidecar_calls() -> None:
    assert _w9_4(_go_routes()) == SIDECAR_CALLS


def test_both_agents_use_the_same_staging_folder_and_egress_file() -> None:
    """The amastan-priv verbs accept only files under /run/amastan/keycloak-broker/ (verbs.go)."""
    py = (ROOT / "host-agent" / "swg_host_agent" / "broker_ops.py").read_text(encoding="utf-8")
    go = (ROOT / "appliance-cli" / "internal" / "agent" / "broker.go").read_text(encoding="utf-8")
    for needle in ('"/run/amastan/keycloak-broker"', '"/run/amastan/egress/mgmt-egress.json"'):
        assert needle in py and needle in go, needle
    verbs = (ROOT / "appliance-cli" / "internal" / "priv" / "verbs.go").read_text(encoding="utf-8")
    assert "/run/amastan/keycloak-broker/" in verbs


# Ruling W9-4 Q1 (CTO): the readers name the one file the host firewall writes. Before the fix both
# agents read /run/amastan/mgmt-egress.json, which nothing writes, so the Directory row never said
# "egress not ready" (it fell back to the firewall sentence).
FIREWALL = ROOT / "packaging" / "host" / "firewall" / "amastan-host-firewall.sh"
UPDATE_ARGV = ROOT / "appliance-cli" / "internal" / "update" / "runtime_argv.go"
OVERLAY = ROOT / "compose" / "overlays" / "mgmt-egress.yml"


def written_state_path() -> str:
    """The fixed path amastan-host-firewall.sh writes (the test-gated override aside)."""
    m = re.search(r"^EGRESS_STATE_FILE=\$\(fw_test_gated_path AMASTAN_MGMT_EGRESS_STATE (\S+)\)$",
                  FIREWALL.read_text(encoding="utf-8"), re.M)
    assert m, "amastan-host-firewall.sh no longer names its egress state file: update this test"
    return m.group(1)


def test_the_writers_agree_on_the_egress_state_file() -> None:
    path = written_state_path()
    assert path.startswith("/run/amastan/"), path
    go = re.search(r'^const MgmtEgressStateLogical = "([^"]+)"$', UPDATE_ARGV.read_text(encoding="utf-8"), re.M)
    assert go and go.group(1) == path, "update.MgmtEgressStateLogical"
    assert f"SIEM_MGMT_EGRESS_STATE={path}" in OVERLAY.read_text(encoding="utf-8"), "the exporter overlay"


def test_both_agents_read_the_file_the_host_firewall_writes() -> None:
    path = written_state_path()
    go = re.search(r'DefaultMgmtEgressState\s*=\s*"([^"]+)"', (ROOT / "appliance-cli/internal/agent/broker.go").read_text(encoding="utf-8"))
    assert go and go.group(1) == path, f"Go agent reads {go and go.group(1)!r}, the host firewall writes {path!r}"
    # W9-SEC1: a fixed path now (no environment read), found by its assignment.
    py = re.search(r'^MGMT_EGRESS_STATE = Path\("([^"]+)"\)$',
                   (ROOT / "host-agent/swg_host_agent/broker_ops.py").read_text(encoding="utf-8"), re.M)
    assert py and py.group(1) == path, f"Python agent reads {py and py.group(1)!r}, the host firewall writes {path!r}"
