"""W9-6 ruling Q1: both host agents serve the "Use my monitoring" route the sidecar calls.

The sidecar (``sidecar/app/own_monitoring.py``) reaches the host through whichever agent the layout runs:
the HA lab's Python agent (``host-agent/swg_host_agent/app.py`` + ``own_monitoring_ops.py``, which runs
``scripts/appliance/apply-own-monitoring.sh``) or the built image's Go ``amastan-agent``
(``appliance-cli/internal/agent/ownmonitoring.go``, which runs ``amastan-priv own-monitoring on|off``).
Same path, same method, same body key, same 1 KiB cap, the same refusal words (ruling Q3), and a
console-only priv verb. Static read of the sources; no agent is started (the W9-2 parity pattern).
"""

from __future__ import annotations

import importlib
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY_AGENT = ROOT / "host-agent" / "swg_host_agent" / "app.py"
PY_OPS = ROOT / "host-agent" / "swg_host_agent" / "own_monitoring_ops.py"
APPLY = ROOT / "scripts" / "appliance" / "apply-own-monitoring.sh"
GO_AGENT = ROOT / "appliance-cli" / "internal" / "agent" / "agent.go"
GO_OWN = ROOT / "appliance-cli" / "internal" / "agent" / "ownmonitoring.go"
GO_AGENT_MAIN = ROOT / "appliance-cli" / "cmd" / "amastan-agent" / "main.go"
PRIV_VERBS = ROOT / "appliance-cli" / "internal" / "priv" / "verbs.go"
PRIV_LIST = ROOT / "appliance-cli" / "internal" / "priv" / "verbs_list.go"
PRIV_LIVE = ROOT / "appliance-cli" / "cmd" / "amastan-priv" / "live.go"
PRIV_OWN = ROOT / "appliance-cli" / "cmd" / "amastan-priv" / "own_monitoring_live.go"
SSH_GATE = ROOT / "packaging" / "host" / "bin" / "amastan-ssh-gate"

AGENT_PATH = "/v1/monitoring/own"
OWN_PATHS = re.compile(r"^/v1/monitoring/")
BODY_KEYS = {"own_monitoring"}


def _python_routes() -> set[tuple[str, str]]:
    text = PY_AGENT.read_text(encoding="utf-8")
    return {(m.upper(), p) for m, p in re.findall(r'@app\.(get|post|put|delete)\("([^"]+)"', text)}


def _go_routes() -> set[tuple[str, str]]:
    text = GO_AGENT.read_text(encoding="utf-8")
    return {(m, p) for m, p in re.findall(r'mux\.HandleFunc\("([A-Z]+) (/[^"]+)"', text)}


def _own(routes: set[tuple[str, str]]) -> set[tuple[str, str]]:
    return {r for r in routes if OWN_PATHS.match(r[1])}


def _py_ops():
    sys.path.insert(0, str(ROOT / "host-agent"))
    assert PY_OPS.is_file(), f"missing {PY_OPS.relative_to(ROOT)}"
    return importlib.import_module("swg_host_agent.own_monitoring_ops")


def _go_string(text: str, name: str) -> str:
    """A Go string constant written on one line, without escapes."""
    m = re.search(rf'\b{name}\s*=\s*"([^"\\]*)"', text)
    assert m, f"no one-line Go constant {name}"
    return m.group(1)


def test_the_route_readers_see_routes() -> None:
    """Guard the parsers: a broken regex would make the parity checks pass on nothing."""
    assert ("PUT", "/v1/metrics/remote-write") in _python_routes()
    assert ("PUT", "/v1/metrics/remote-write") in _go_routes()


def test_sidecar_calls_one_route() -> None:
    from sidecar.app import own_monitoring

    assert own_monitoring.AGENT_PATH == AGENT_PATH


def test_python_agent_serves_exactly_the_sidecar_call() -> None:
    assert _own(_python_routes()) == {("PUT", AGENT_PATH)}


def test_go_agent_serves_exactly_the_sidecar_call() -> None:
    assert _own(_go_routes()) == {("PUT", AGENT_PATH)}


def test_body_key_and_cap_match() -> None:
    m = _py_ops()
    assert set(m.BODY_KEYS) == BODY_KEYS
    assert re.search(r"^OWN_MONITORING_MAX_BODY = 1024$", PY_AGENT.read_text(encoding="utf-8"), re.M)
    assert GO_OWN.is_file(), f"missing {GO_OWN.relative_to(ROOT)}"
    go = GO_OWN.read_text(encoding="utf-8")
    assert set(re.findall(r'`json:"([a-z_]+)(?:,[a-z]+)?"`', go)) >= BODY_KEYS | {"state", "stopped", "started"}
    assert re.search(r"ownMonitoringMaxBody\s*=\s*1 << 10\b", go)
    assert f'"{AGENT_PATH}"' in go


def test_the_refusal_words_are_the_same_everywhere() -> None:
    """Ruling Q3: one refusal, naming both settings, in the sidecar, the Python agent and the Go agent."""
    from sidecar.app import own_monitoring

    text = own_monitoring.CONFLICT
    for needle in ("SWG_OWN_MONITORING", "--modules", "obs_full", "Nothing changed"):
        assert needle in text, needle
    assert _py_ops().CONFLICT == text
    assert _go_string(GO_OWN.read_text(encoding="utf-8"), "OwnMonitoringConflict") == text


def test_neither_agent_takes_service_names_from_the_body() -> None:
    m = _py_ops()
    assert set(m.NEVER) == {"prometheus_ha", "alertmanager"}
    go = GO_OWN.read_text(encoding="utf-8")
    assert '"prometheus_ha"' in go and '"alertmanager"' in go
    # The Python agent runs a fixed script path: no environment override (ruling W9-1 TEST-OVERRIDES).
    assert m.APPLY_CMD == "/home/swg/swg-project/scripts/appliance/apply-own-monitoring.sh"
    src = PY_OPS.read_text(encoding="utf-8")
    assert not re.search(r"\bos\.(getenv|environ)\b|\bgetenv\(", src), "the Python agent reads the environment"
    assert APPLY.is_file() and os.access(APPLY, os.X_OK), f"{APPLY.relative_to(ROOT)} missing or not executable"


def test_go_side_runs_through_a_console_only_priv_verb() -> None:
    verbs = PRIV_VERBS.read_text(encoding="utf-8")
    assert re.search(r'VerbOwnMonitoring\s*=\s*"own-monitoring"', verbs), "no own-monitoring amastan-priv verb"
    assert "VerbOwnMonitoring" in PRIV_LIST.read_text(encoding="utf-8")
    assert "priv.VerbOwnMonitoring" in PRIV_LIVE.read_text(encoding="utf-8")
    assert "priv.VerbOwnMonitoring" in GO_AGENT_MAIN.read_text(encoding="utf-8")
    assert PRIV_OWN.is_file(), f"missing {PRIV_OWN.relative_to(ROOT)}"
    gate = re.search(r"(?s)AMASTAN_PRIV_VERBS=\((.*?)\)", SSH_GATE.read_text(encoding="utf-8"))
    assert gate and "own-monitoring" not in gate.group(1).split(), "own-monitoring must never be reachable over SSH"
