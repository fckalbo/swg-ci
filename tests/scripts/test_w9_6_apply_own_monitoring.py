"""W9-6 ruling Q1: ``scripts/appliance/apply-own-monitoring.sh on|off`` (HA lab, Python host-agent).

The real module resolver decides; compose is a stub that logs its argv (no container is touched).
runtime.env and the stack ``.env`` live in a temporary folder (``AMASTAN_RUNTIME_ENV_FORCE``,
``REMOTE_DIR``), so the repository's files are never written.

* on (HA): ``stop`` then ``rm -f`` of exactly the monitoring set, ``SWG_OWN_MONITORING=1`` saved
  (other lines kept; the file stays 0600 and keeps its owner), one JSON line on stdout.
* off (HA): ``up -d --no-deps`` of the set, ``SWG_OWN_MONITORING=0`` saved.
* Standard: nothing to stop; the switch is still saved.
* Ruling Q3: the saved operator list (``SWG_MODULES_ENABLED``) names ``obs_full`` -> exit 3, both
  settings named, nothing run, nothing saved.
* A compose failure saves nothing; Prometheus and Alertmanager are never in an argv.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/appliance/apply-own-monitoring.sh"
# W9-SEC1: AMASTAN_RUNTIME_ENV_FORCE is test-gated, so each run is under the disposable-VM marker.
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"
MONITORING_SET = {"grafana_ha", "loki", "loki-init", "promtail", "tempo", "otel-collector", "cadvisor"}
NEVER = {"prometheus_ha", "alertmanager"}
DOTENV = "REDIS_PASSWORD='keep-me'\nSWG_OWN_MONITORING=0\nSWG_SSO_ENABLED=0\n"


def _box(tmp_path: Path, *, layout: str = "ha", modules: str | None = None, dotenv: str | None = DOTENV):
    log = tmp_path / "compose.log"
    log.write_text("", encoding="utf-8")
    stub = tmp_path / "compose-stub"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f'printf "%s\\n" "$*" >>"{log}"\n'
        f'if [[ -f "{tmp_path}/fail" ]]; then echo "stub failure" >&2; exit 1; fi\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    runtime = tmp_path / "runtime.env"
    lines = [f"SWG_LAYOUT={layout}", f"SWG_COMPOSE_CMD='{stub} compose -p amastan'"]
    if modules is not None:
        lines.insert(1, f"SWG_MODULES_ENABLED={modules}")
    runtime.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env_file = tmp_path / ".env"
    if dotenv is not None:
        env_file.write_text(dotenv, encoding="utf-8")
        env_file.chmod(0o600)
    return log, runtime, env_file


def _run(tmp_path: Path, runtime: Path, *args: str) -> subprocess.CompletedProcess:
    drop = {"SWG_OWN_MONITORING", "SWG_MODULES_ENABLED", "SWG_LAYOUT", "SWG_PACK", "SWG_COMPOSE_CMD", "REMOTE_DIR"}
    env = {k: v for k, v in os.environ.items() if k not in drop and not k.startswith("AMASTAN_")}
    env["AMASTAN_RUNTIME_ENV_FORCE"] = str(runtime)
    env["AMASTAN_MODULES_FILE"] = str(tmp_path / "no-operator-modules.yaml")
    env["REMOTE_DIR"] = str(tmp_path)
    return subprocess.run([str(WITH_MARKER), "bash", str(SCRIPT), *args], capture_output=True, text=True, env=env, cwd=ROOT,
                          timeout=120)


def _calls(log: Path) -> list[list[str]]:
    return [line.split() for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


def _reply(proc: subprocess.CompletedProcess) -> dict:
    assert proc.returncode == 0, (proc.returncode, proc.stderr)
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _switch(env_file: Path) -> list[str]:
    return [ln for ln in env_file.read_text(encoding="utf-8").splitlines() if ln.startswith("SWG_OWN_MONITORING=")]


def test_on_stops_exactly_the_set_and_saves_the_switch(tmp_path: Path) -> None:
    log, runtime, env_file = _box(tmp_path)
    out = _reply(_run(tmp_path, runtime, "on"))
    calls = _calls(log)
    assert [c[3:6] for c in calls] == [["--profile", "mod-obs_full", "stop"], ["--profile", "mod-obs_full", "rm"]], calls
    assert set(calls[0][6:]) == MONITORING_SET
    assert calls[1][6] == "-f" and set(calls[1][7:]) == MONITORING_SET
    assert out == {"state": "on", "stopped": sorted(MONITORING_SET), "started": []}
    assert _switch(env_file) == ["SWG_OWN_MONITORING=1"]
    text = env_file.read_text(encoding="utf-8")
    assert "REDIS_PASSWORD='keep-me'" in text and "SWG_SSO_ENABLED=0" in text
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600


def test_off_starts_the_set_and_saves_the_switch(tmp_path: Path) -> None:
    log, runtime, env_file = _box(tmp_path, dotenv=DOTENV.replace("SWG_OWN_MONITORING=0", "SWG_OWN_MONITORING=1"))
    out = _reply(_run(tmp_path, runtime, "off"))
    calls = _calls(log)
    assert len(calls) == 1 and calls[0][3:5] == ["--profile", "mod-obs_full"], calls
    assert calls[0][5:8] == ["up", "-d", "--no-deps"] and set(calls[0][8:]) == MONITORING_SET
    assert out == {"state": "off", "stopped": [], "started": sorted(MONITORING_SET)}
    assert _switch(env_file) == ["SWG_OWN_MONITORING=0"]


def test_standard_has_nothing_to_stop_but_saves_the_switch(tmp_path: Path) -> None:
    log, runtime, env_file = _box(tmp_path, layout="standard")
    out = _reply(_run(tmp_path, runtime, "on"))
    assert _calls(log) == []
    assert out == {"state": "on", "stopped": [], "started": []}
    assert _switch(env_file) == ["SWG_OWN_MONITORING=1"]


def test_q3_operator_list_naming_obs_full_is_refused(tmp_path: Path) -> None:
    log, runtime, env_file = _box(tmp_path, modules="core,dlp,obs_full")
    before = env_file.read_text(encoding="utf-8")
    proc = _run(tmp_path, runtime, "on")
    assert proc.returncode == 3, (proc.returncode, proc.stdout, proc.stderr)
    assert "SWG_OWN_MONITORING=1" in proc.stderr and "--modules" in proc.stderr and "obs_full" in proc.stderr
    assert proc.stdout == ""
    assert _calls(log) == []
    assert env_file.read_text(encoding="utf-8") == before


def test_off_with_the_operator_list_naming_obs_full_starts_it(tmp_path: Path) -> None:
    log, runtime, env_file = _box(tmp_path, modules="core,dlp,obs_full")
    out = _reply(_run(tmp_path, runtime, "off"))
    assert set(out["started"]) == MONITORING_SET and len(_calls(log)) == 1
    assert _switch(env_file) == ["SWG_OWN_MONITORING=0"]


def test_a_compose_failure_saves_nothing(tmp_path: Path) -> None:
    log, runtime, env_file = _box(tmp_path)
    (tmp_path / "fail").write_text("", encoding="utf-8")
    before = env_file.read_text(encoding="utf-8")
    proc = _run(tmp_path, runtime, "on")
    assert proc.returncode == 1, (proc.returncode, proc.stderr)
    assert proc.stdout == ""
    assert env_file.read_text(encoding="utf-8") == before
    assert len(_calls(log)) == 1


@pytest.mark.parametrize("args", [[], ["stop"], ["on", "loki"], ["ON"], ["--profile"]])
def test_usage(tmp_path: Path, args: list[str]) -> None:
    log, runtime, env_file = _box(tmp_path)
    before = env_file.read_text(encoding="utf-8")
    proc = _run(tmp_path, runtime, *args)
    assert proc.returncode == 2, (args, proc.returncode, proc.stderr)
    assert _calls(log) == [] and env_file.read_text(encoding="utf-8") == before


def test_missing_runtime_env_or_dotenv_refuses(tmp_path: Path) -> None:
    log, runtime, _env_file = _box(tmp_path, dotenv=None)
    proc = _run(tmp_path, runtime, "on")
    assert proc.returncode == 1 and ".env" in proc.stderr, (proc.returncode, proc.stderr)
    runtime.unlink()
    proc = _run(tmp_path, runtime, "on")
    assert proc.returncode == 1 and "runtime.env" in proc.stderr, (proc.returncode, proc.stderr)
    assert _calls(log) == []


def test_never_prometheus_or_alertmanager(tmp_path: Path) -> None:
    log, runtime, _env_file = _box(tmp_path)
    _reply(_run(tmp_path, runtime, "on"))
    _reply(_run(tmp_path, runtime, "off"))
    for call in _calls(log):
        assert not set(call) & NEVER, call


def test_script_is_executable_and_strict() -> None:
    assert os.access(SCRIPT, os.X_OK)
    assert "set -euo pipefail" in SCRIPT.read_text(encoding="utf-8")


# --- ruling W9-6 P3-FOLD: the caller's environment never reaches the resolver ----------------------


def _poisoned_env(tmp_path: Path, runtime: Path) -> tuple[dict[str, str], Path]:
    """What a host agent's own environment could carry. Each piece writes the marker if it runs, and
    AMASTAN_MODULES_FILE names obs_full, which would turn "on" into the Q3 refusal (exit 3)."""
    marker = tmp_path / "poison-ran"
    poison = tmp_path / "poison"
    poison.mkdir()
    for mod in ("sitecustomize.py", "usercustomize.py", "json.py", "argparse.py"):
        (poison / mod).write_text(f"open({str(marker)!r}, 'a').write({mod!r} + '\\n')\n", encoding="utf-8")
    fake = poison / "python3"
    fake.write_text(f'#!/bin/sh\necho "PATH python3" >>"{marker}"\nexit 97\n', encoding="utf-8")
    fake.chmod(0o755)
    startup = tmp_path / "startup.py"
    startup.write_text(f"open({str(marker)!r}, 'a').write('startup\\n')\n", encoding="utf-8")
    operator = tmp_path / "operator-modules.yaml"
    operator.write_text("enabled: [core, dlp, obs_full]\n", encoding="utf-8")
    drop = {"SWG_OWN_MONITORING", "SWG_MODULES_ENABLED", "SWG_LAYOUT", "SWG_PACK", "SWG_COMPOSE_CMD", "REMOTE_DIR"}
    env = {k: v for k, v in os.environ.items() if k not in drop and not k.startswith("AMASTAN_")}
    env.update(
        {
            "AMASTAN_RUNTIME_ENV_FORCE": str(runtime),
            "REMOTE_DIR": str(tmp_path),
            "PATH": f"{poison}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "PYTHONPATH": str(poison),
            "PYTHONSTARTUP": str(startup),
            "PYTHONHOME": str(poison),
            "PYTHONINSPECT": "1",
            "AMASTAN_MODULES_FILE": str(operator),
            "SWG_OWN_MONITORING": "0",
        }
    )
    return env, marker


@pytest.mark.parametrize("arg", ["on", "off"])
def test_the_callers_environment_has_no_effect(tmp_path: Path, arg: str) -> None:
    """The resolver runs as the Go priv path runs it: /usr/bin/python3 -I with a fixed environment.
    So PYTHONPATH, PYTHONSTARTUP, PYTHONHOME, a python3 earlier on PATH and AMASTAN_MODULES_FILE from
    the caller change nothing: same plan, same calls, and none of them ran."""
    dotenv = DOTENV if arg == "on" else DOTENV.replace("SWG_OWN_MONITORING=0", "SWG_OWN_MONITORING=1")
    log, runtime, env_file = _box(tmp_path, dotenv=dotenv)
    env, marker = _poisoned_env(tmp_path, runtime)
    proc = subprocess.run([str(WITH_MARKER), "bash", str(SCRIPT), arg], capture_output=True, text=True, env=env, cwd=ROOT,
                          timeout=120)
    out = _reply(proc)
    assert not marker.exists(), marker.read_text(encoding="utf-8")
    key = "stopped" if arg == "on" else "started"
    assert set(out[key]) == MONITORING_SET, out
    assert _switch(env_file) == [f"SWG_OWN_MONITORING={1 if arg == 'on' else 0}"]


def test_every_python_child_is_isolated() -> None:
    """No bare python3 is left in the script: each child is /usr/bin/python3 -I under env -i."""
    text = SCRIPT.read_text(encoding="utf-8")
    code = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    calls = [ln for ln in code if re.search(r"(?<![/\w-])python3\b", ln)]
    assert calls == [], calls
    assert "/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8" in text
    assert all("/usr/bin/python3 -I" in ln for ln in code if "/usr/bin/python3" in ln)


def test_the_saved_env_keeps_its_owner_and_is_0600(tmp_path: Path) -> None:
    """P4: the same rule as the Go agent (stackenv.SetDotenvKey): the .env holds the stack's secrets,
    so it is written 0600 whatever mode it had, and it keeps its owner."""
    log, runtime, env_file = _box(tmp_path)
    env_file.chmod(0o644)
    owner = (env_file.stat().st_uid, env_file.stat().st_gid)
    _reply(_run(tmp_path, runtime, "on"))
    st = env_file.stat()
    assert stat.S_IMODE(st.st_mode) == 0o600, oct(st.st_mode)
    assert (st.st_uid, st.st_gid) == owner
    assert not list(tmp_path.glob(".env.*")), list(tmp_path.glob(".env.*"))


# --- founder ruling W9-6 Q2 "Drop it": the switch never changes Prometheus retention ----------------

SWITCH_PATH = [
    "scripts/appliance/apply-own-monitoring.sh",
    "scripts/appliance/resolve_modules.py",
    "scripts/appliance/lib-modules.sh",
    "host-agent/swg_host_agent/own_monitoring_ops.py",
    "sidecar/app/own_monitoring.py",
    "appliance-cli/internal/agent/ownmonitoring.go",
    "appliance-cli/cmd/amastan-priv/own_monitoring_live.go",
]


@pytest.mark.parametrize("arg", ["on", "off"])
def test_the_switch_never_restarts_prometheus_or_rewrites_other_settings(tmp_path: Path, arg: str) -> None:
    """Retention is a Prometheus flag; changing it recreates prometheus_ha (against D9). The switch
    names its services in every compose call (a bare `up`/`restart` would recreate Prometheus), never
    Prometheus or Alertmanager, never --force-recreate; and every other .env line stays as it was."""
    retention = "PROMETHEUS_RETENTION=15d\n"
    dotenv = DOTENV + retention
    if arg == "off":
        dotenv = dotenv.replace("SWG_OWN_MONITORING=0", "SWG_OWN_MONITORING=1")
    log, runtime, env_file = _box(tmp_path, dotenv=dotenv)
    others = [ln for ln in dotenv.splitlines() if not ln.startswith("SWG_OWN_MONITORING=")]
    _reply(_run(tmp_path, runtime, arg))
    calls = _calls(log)
    assert calls, "the HA switch calls compose"
    for call in calls:
        verb = call[5]
        names = [a for a in call[6:] if not a.startswith("-")]
        assert verb in {"stop", "rm", "up"}, call
        assert names and set(names) <= MONITORING_SET, call
        assert "--force-recreate" not in call and "restart" not in call, call
        assert not any("retention" in a or "storage.tsdb" in a for a in call), call
    kept = [ln for ln in env_file.read_text(encoding="utf-8").splitlines() if not ln.startswith("SWG_OWN_MONITORING=")]
    assert kept == others


def test_nothing_on_the_switch_path_reads_or_writes_retention() -> None:
    for rel in SWITCH_PATH:
        text = (ROOT / rel).read_text(encoding="utf-8").lower()
        assert "retention" not in text and "storage.tsdb" not in text, rel
