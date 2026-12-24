"""W9-6 ruling Q1: "Use my monitoring" on the Python host-agent (HA lab), design §5.2.

* ``PUT /v1/monitoring/own`` takes ``{"own_monitoring": true|false}`` and nothing else (body cap 1 KiB),
  behind the agent token like every route.
* It runs ``apply-own-monitoring.sh on|off`` (a fixed path, no environment override). The script and
  the module resolver decide what stops or starts; the body never names a service.
* Exit 3 from the script is the Q3 refusal (the operator's module list names ``obs_full``): 409 with
  fixed words naming both settings. Any other failure: 503. A reply naming Prometheus or Alertmanager
  is refused (503): the switch never touches them (founder D9).
"""

from __future__ import annotations

import json
import secrets
import subprocess

import pytest
from fastapi.testclient import TestClient

from swg_host_agent.app import app

AGENT_PATH = "/v1/monitoring/own"
SCRIPT = "/home/swg/swg-project/scripts/appliance/apply-own-monitoring.sh"
MONITORING_SET = ["cadvisor", "grafana_ha", "loki", "loki-init", "otel-collector", "promtail", "tempo"]


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    from swg_host_agent import app as app_mod

    monkeypatch.setattr(app_mod, "check_mutation_rate_limit", lambda: None)
    monkeypatch.setattr(app_mod, "check_request_rate_limit", lambda: None)


@pytest.fixture
def ops(monkeypatch: pytest.MonkeyPatch):
    from swg_host_agent import own_monitoring_ops as m

    calls: list[list[str]] = []
    result = {"rc": 0, "stdout": None, "raise": None}

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        if result["raise"] is not None:
            raise result["raise"]
        on = cmd[-1] == "on"
        out = result["stdout"]
        if out is None:
            out = json.dumps({"state": "on" if on else "off", "stopped": MONITORING_SET if on else [], "started": [] if on else MONITORING_SET})
        return subprocess.CompletedProcess(cmd, result["rc"], stdout="compose noise\n" + out + "\n", stderr="")

    monkeypatch.setattr(m.subprocess, "run", fake_run)
    return m, calls, result


def test_put_requires_the_agent_token(monkeypatch: pytest.MonkeyPatch, ops) -> None:
    from swg_host_agent.auth import TOKEN_HEADER

    _m, calls, _result = ops
    token = secrets.token_hex(16)
    monkeypatch.setenv("SWG_HOST_AGENT_TOKEN", token)
    client = TestClient(app)
    body = {"own_monitoring": True}
    assert client.put(AGENT_PATH, json=body).status_code == 401
    assert client.put(AGENT_PATH, json=body, headers={TOKEN_HEADER: "wrong-" + token}).status_code == 401
    assert calls == []
    ok = client.put(AGENT_PATH, json=body, headers={TOKEN_HEADER: token})
    assert ok.status_code == 200, (ok.status_code, ok.text)


@pytest.mark.parametrize("on,verb", [(True, "on"), (False, "off")])
def test_runs_the_fixed_script_with_on_or_off_only(ops, on: bool, verb: str) -> None:
    _m, calls, _result = ops
    r = TestClient(app).put(AGENT_PATH, json={"own_monitoring": on})
    assert r.status_code == 200, (r.status_code, r.text)
    assert calls == [[SCRIPT, verb]]
    out = r.json()
    assert set(out) == {"state", "stopped", "started"} and out["state"] == verb


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"own_monitoring": "yes"},
        {"own_monitoring": 1},
        {"own_monitoring": None},
        {"own_monitoring": True, "services": ["prometheus_ha"]},
        {"on": True},
        [True],
        "on",
    ],
)
def test_refuses_any_other_body(ops, body) -> None:
    _m, calls, _result = ops
    r = TestClient(app).put(AGENT_PATH, json=body)
    assert r.status_code == 400, (body, r.status_code, r.text)
    assert calls == []


def test_refuses_invalid_json_and_a_large_body(ops) -> None:
    _m, calls, _result = ops
    client = TestClient(app)
    assert client.put(AGENT_PATH, content=b"{not json", headers={"Content-Type": "application/json"}).status_code == 400
    big = json.dumps({"own_monitoring": True, "pad": "x" * 2048})
    assert client.put(AGENT_PATH, content=big.encode(), headers={"Content-Type": "application/json"}).status_code == 413
    assert calls == []


def test_exit_3_is_the_q3_refusal(ops) -> None:
    m, calls, result = ops
    result["rc"] = 3
    result["stdout"] = ""
    r = TestClient(app).put(AGENT_PATH, json={"own_monitoring": True})
    assert r.status_code == 409, (r.status_code, r.text)
    detail = r.json()["detail"]
    assert detail == m.CONFLICT
    assert "SWG_OWN_MONITORING" in detail and "--modules" in detail and "obs_full" in detail
    assert calls == [[SCRIPT, "on"]]


@pytest.mark.parametrize(
    "failure",
    ["exit1", "exit2", "timeout", "oserror", "no_json", "never_service", "wrong_state", "not_a_list"],
)
def test_other_failures_are_503(ops, failure: str) -> None:
    _m, _calls, result = ops
    if failure == "exit1":
        result["rc"] = 1
    elif failure == "exit2":
        result["rc"] = 2
    elif failure == "timeout":
        result["raise"] = subprocess.TimeoutExpired(SCRIPT, 1)
    elif failure == "oserror":
        result["raise"] = FileNotFoundError(SCRIPT)
    elif failure == "no_json":
        result["stdout"] = "OK"
    elif failure == "never_service":
        result["stdout"] = json.dumps({"state": "on", "stopped": ["loki", "prometheus_ha"], "started": []})
    elif failure == "wrong_state":
        result["stdout"] = json.dumps({"state": "off", "stopped": [], "started": []})
    elif failure == "not_a_list":
        result["stdout"] = json.dumps({"state": "on", "stopped": "loki", "started": []})
    r = TestClient(app).put(AGENT_PATH, json={"own_monitoring": True})
    assert r.status_code == 503, (failure, r.status_code, r.text)
    assert "prometheus_ha" not in r.text


def test_reply_never_names_prometheus_or_alertmanager(ops) -> None:
    for on in (True, False):
        r = TestClient(app).put(AGENT_PATH, json={"own_monitoring": on})
        assert r.status_code == 200
        named = set(r.json()["stopped"]) | set(r.json()["started"])
        assert not named & {"prometheus_ha", "alertmanager"}


def test_the_script_runs_with_a_timeout_below_the_sidecars(ops) -> None:
    m, _calls, _result = ops
    assert 0 < m.APPLY_TIMEOUT_S < 120.0


# --- ruling W9-6 P3-FOLD: the agent never passes its own environment to the script -----------------

AGENT_ENV = {
    "PYTHONPATH": "/nonexistent/poison",
    "PYTHONSTARTUP": "/nonexistent/startup.py",
    "PYTHONHOME": "/nonexistent",
    "LD_PRELOAD": "/nonexistent/evil.so",
    "SWG_HOST_AGENT_TOKEN": "agent-token-must-not-leak",
    "AMASTAN_MODULES_FILE": "/nonexistent/modules.yaml",
    "SWG_OWN_MONITORING": "0",
    "HTTPS_PROXY": "http://192.0.2.1:3128",
}
CLEAN = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/root", "USER": "root"}


def test_apply_gives_the_script_the_fixed_clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Like the Go priv path (priv.CleanExecEnv): PATH, LANG, HOME and USER, nothing else."""
    from swg_host_agent import own_monitoring_ops as m

    for k, v in AGENT_ENV.items():
        monkeypatch.setenv(k, v)
    seen: list[dict] = []

    def fake_run(cmd, **kwargs):
        seen.append(kwargs)
        out = json.dumps({"state": "on", "stopped": MONITORING_SET, "started": []})
        return subprocess.CompletedProcess(cmd, 0, stdout=out + "\n", stderr="")

    monkeypatch.setattr(m.subprocess, "run", fake_run)
    m.apply({"own_monitoring": True})
    assert len(seen) == 1
    assert seen[0].get("env") == CLEAN, seen[0].get("env")


def test_an_injected_agent_environment_never_reaches_the_child(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """A real child process: what it sees is the fixed set, whatever the agent's own environment holds."""
    from swg_host_agent import own_monitoring_ops as m

    for k, v in AGENT_ENV.items():
        monkeypatch.setenv(k, v)
    dump = tmp_path / "child-env"
    script = tmp_path / "apply-own-monitoring.sh"
    script.write_text(
        "#!/bin/sh\n"
        f'/usr/bin/env >"{dump}"\n'
        "echo '{\"state\": \"off\", \"stopped\": [], \"started\": []}'\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setattr(m, "APPLY_CMD", str(script))
    assert m.apply({"own_monitoring": False}) == {"state": "off", "stopped": [], "started": []}
    seen = dict(line.split("=", 1) for line in dump.read_text(encoding="utf-8").splitlines() if "=" in line)
    for shell_own in ("PWD", "SHLVL", "_", "OLDPWD"):
        seen.pop(shell_own, None)
    assert seen == CLEAN, seen
    assert "agent-token-must-not-leak" not in dump.read_text(encoding="utf-8")
