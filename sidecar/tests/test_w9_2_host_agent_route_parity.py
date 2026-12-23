"""W9-2 ruling R3: both host agents serve the metrics push route the sidecar calls, so they cannot drift.

The sidecar reaches the host through whichever agent the layout runs: the HA lab's Python agent
(``host-agent/swg_host_agent/app.py``, socket ``/run/ai-swg/host-agent.sock``) or the built image's Go
``amastan-agent`` (``appliance-cli/internal/agent``, socket ``/run/amastan-agent/agent.sock``,
``compose/community/appliance-services.yml:78``). Same path, same method, same payload keys, same
folder, same owner, same name rule, and a ``metrics-push`` amastan-priv verb for the Go side
(design §4.6). Static read of the sources: no agent is started (same pattern as W9-4's
``test_w9_4_host_agent_route_parity.py``).
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY_AGENT = ROOT / "host-agent" / "swg_host_agent" / "app.py"
PY_OPS = ROOT / "host-agent" / "swg_host_agent" / "metrics_push_ops.py"
GO_AGENT = ROOT / "appliance-cli" / "internal" / "agent" / "agent.go"
GO_PUSH = ROOT / "appliance-cli" / "internal" / "agent" / "metricspush.go"
PRIV_VERBS = ROOT / "appliance-cli" / "internal" / "priv" / "verbs.go"
PRIV_LIST = ROOT / "appliance-cli" / "internal" / "priv" / "verbs_list.go"
PRIV_LIVE = ROOT / "appliance-cli" / "cmd" / "amastan-priv" / "live.go"

PUSH_PATHS = re.compile(r"^/v1/metrics/")
AGENT_PATH = "/v1/metrics/remote-write"
BODY_KEYS = {"enabled", "destinations"}
DEST_KEYS = {"name", "url", "profile", "ca_pem", "token"}
FOLDER = "/var/lib/amastan/metrics-push"
NAME_RULE = "^[a-z0-9][a-z0-9-]{0,62}$"


def _python_routes() -> set[tuple[str, str]]:
    text = PY_AGENT.read_text(encoding="utf-8")
    return {(m.upper(), p) for m, p in re.findall(r'@app\.(get|post|put|delete)\("([^"]+)"', text)}


def _go_routes() -> set[tuple[str, str]]:
    text = GO_AGENT.read_text(encoding="utf-8")
    return {(m, p) for m, p in re.findall(r'mux\.HandleFunc\("([A-Z]+) (/[^"]+)"', text)}


def _push(routes: set[tuple[str, str]]) -> set[tuple[str, str]]:
    return {r for r in routes if PUSH_PATHS.match(r[1])}


def test_the_route_readers_see_routes() -> None:
    """Guard the parsers themselves: a broken regex would make the parity check pass on nothing."""
    assert ("PUT", "/v1/admin-ui/scheme") in _python_routes()
    assert ("PUT", "/v1/admin-ui/scheme") in _go_routes()


def test_sidecar_calls_one_push_route() -> None:
    from sidecar.app import metrics_push

    assert metrics_push.AGENT_PATH == AGENT_PATH


def test_python_agent_serves_exactly_the_sidecar_call() -> None:
    assert _push(_python_routes()) == {("PUT", AGENT_PATH)}


def test_go_agent_serves_exactly_the_sidecar_call() -> None:
    assert _push(_go_routes()) == {("PUT", AGENT_PATH)}


def _py_ops():
    import importlib.util
    import sys

    sys.path.insert(0, str(ROOT / "host-agent"))
    spec = importlib.util.find_spec("swg_host_agent.metrics_push_ops")
    assert spec is not None, f"missing {PY_OPS.relative_to(ROOT)}"
    return importlib.import_module("swg_host_agent.metrics_push_ops")


def test_payload_folder_owner_and_name_rule_match() -> None:
    m = _py_ops()
    assert set(m.BODY_KEYS) == BODY_KEYS and set(m.DEST_KEYS) == DEST_KEYS
    assert str(m.BASE_DIR) == FOLDER and m.NAME_RULE == NAME_RULE
    assert (m.NOBODY_UID, m.NOBODY_GID) == (65534, 65534)

    assert GO_PUSH.is_file(), f"missing {GO_PUSH.relative_to(ROOT)}"
    go = GO_PUSH.read_text(encoding="utf-8")
    tags = set(re.findall(r'`json:"([a-z_]+)(?:,[a-z]+)?"`', go))
    assert BODY_KEYS | DEST_KEYS <= tags, sorted((BODY_KEYS | DEST_KEYS) - tags)
    assert f'"{FOLDER}"' in go
    assert NAME_RULE in go, "Go agent uses another name rule"
    assert re.search(r"\b65534\b", go), "Go agent does not chown to nobody 65534"


def test_go_side_runs_compose_through_a_priv_verb() -> None:
    verbs = PRIV_VERBS.read_text(encoding="utf-8")
    assert re.search(r'VerbMetricsPush\s*=\s*"metrics-push"', verbs), "no metrics-push amastan-priv verb"
    assert "VerbMetricsPush" in PRIV_LIST.read_text(encoding="utf-8")
    assert "priv.VerbMetricsPush" in PRIV_LIVE.read_text(encoding="utf-8")


def test_both_agents_create_the_tree_and_report_the_data_subnet() -> None:
    """R5 items 3, 7, 9: both agents create base/secrets/remote_write 0700 owned by 65534, refuse a
    symlinked folder, and report the data subnet they refuse (``data_cidrs`` in the reply). The
    behaviour is tested in each agent's own tests; this pins that neither side lacks it."""
    py = PY_OPS.read_text(encoding="utf-8")
    assert "def _ensure_tree" in py and "0o700" in py, "Python agent does not create the folder tree 0700"
    assert re.search(r"os\.chown\(\w+, NOBODY_UID, NOBODY_GID\)", py), "Python agent does not chown the folders"
    assert "is_symlink()" in py and "folder is a link" in py, "Python agent follows a symlinked folder"
    assert '"data_cidrs"' in py
    go = GO_PUSH.read_text(encoding="utf-8")
    assert "os.MkdirAll(dir, 0o700)" in go and "s.metricsChown(dir)" in go
    assert "folder is a link" in go
    assert '"data_cidrs"' in go
