"""W9-6: the "Use my monitoring" switch in real renders (docs/design/w9-6-use-my-monitoring.md §2, §4, §9).

``docker compose config`` only (never ``up``), in a temporary project directory
(``run_compose_config_in_temp_project``): the repository's ``.env`` and ``secrets/`` are never written.
Docker is required: a host without it fails these tests, it does not skip them.

* HA: the switch removes exactly the monitoring set; Prometheus, Alertmanager, node-exporter and
  every sidecar keep the same definition; no published port is added and none binds 0.0.0.0.
* Standard and Community: nothing to remove, the same render apart from the sidecar seed.
* Lite frozen (ruling W9-6-LITE, W9-5 LITE-PIN): the Lite pack and lab ``lite`` render no seed, with
  the switch on or off; the Community pack, lab ``standard`` and HA sidecars get it.
* Retention guard: ``prometheus_ha`` renders identically with the switch on or off, and with
  W9-2's push on (the switch never restarts Prometheus; design §7).
* Deploy: ``amastan_stop_module_services_off`` (lib-modules.sh, called by deploy-lab-appliance-ha.sh)
  stops exactly the set when the switch is on, and nothing when it is off.
* Ruling Q3: ``amastan_apply_modules_to_compose`` fails (exit 3) when the switch is on and ``--modules``
  names ``obs_full``, so the deploy stops; any other resolver error stops it too.
"""

from __future__ import annotations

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
from pack_memory_budget import is_one_shot_service  # noqa: E402

MONITORING_SET = {"grafana_ha", "loki", "loki-init", "promtail", "tempo", "otel-collector", "cadvisor"}
RESIDENT = MONITORING_SET - {"loki-init"}
KEEP_SAME = ("prometheus_ha", "alertmanager", "node-exporter")
SIDECARS = ("sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d")
PLANES = {"SWG_MGMT_IP": "192.0.2.10", "SWG_DATA_IP": "192.0.2.11"}


@pytest.fixture(scope="module")
def base_env() -> dict[str, str]:
    assert shutil.which("docker"), "docker is required for the W9-6 render tests"
    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    env.update(PLANES)
    for key in ("SWG_OWN_MONITORING", "SWG_METRICS_PUSH_ENABLED", "SWG_DEPLOY_MODULES", "AMASTAN_MODULES_FILE"):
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


def _community(env: dict[str, str], pack: str = "community") -> dict[str, Any]:
    e = dict(env)
    e.update(pack_sku_mem_limits(pack))
    return run_compose_config_in_temp_project(compose_argv_with_env_file(appliance_pack_argv(pack, e)), e)


_PROJECT = re.compile(r"compose-project-[A-Za-z0-9_]+")


def _services(merged: dict[str, Any]) -> dict[str, Any]:
    """Services with the temporary project directory (one per render) replaced by one name, so
    two renders compare on what they define, not on where they were rendered."""
    text = _PROJECT.sub("compose-project-X", json.dumps(merged.get("services") or {}, sort_keys=True))
    return json.loads(text)


def _published(merged: dict[str, Any]) -> set[tuple[str, str, str, str]]:
    out = set()
    for name, spec in _services(merged).items():
        for p in (spec or {}).get("ports") or []:
            if isinstance(p, dict) and p.get("published"):
                out.add((name, str(p.get("host_ip") or ""), str(p.get("published")), str(p.get("target"))))
    return out


def _assert_binds(merged: dict[str, Any]) -> None:
    for name, host_ip, published, _target in _published(merged):
        assert host_ip and host_ip not in ("0.0.0.0", "::"), f"{name} publishes {published} on {host_ip or 'all'}"


def _env_of(spec: dict[str, Any]) -> dict[str, str]:
    raw = (spec or {}).get("environment") or {}
    if isinstance(raw, list):
        return dict(item.split("=", 1) for item in raw if "=" in item)
    return {k: str(v) for k, v in raw.items()}


def _without_seed(spec: dict[str, Any]) -> dict[str, Any]:
    spec = dict(spec or {})
    env = _env_of(spec)
    env.pop("SWG_OWN_MONITORING", None)
    spec["environment"] = env
    return spec


@pytest.fixture(scope="module")
def ha(base_env):
    return _lab("ha", base_env), _lab("ha", _with(base_env, SWG_OWN_MONITORING="1"))


def test_ha_switch_removes_exactly_the_monitoring_set(ha) -> None:
    off, on = ha
    removed = set(_services(off)) - set(_services(on))
    assert removed == MONITORING_SET, sorted(removed)
    assert set(_services(on)) - set(_services(off)) == set()
    assert {n for n in removed if not is_one_shot_service(_services(off)[n] or {})} == RESIDENT
    for name in KEEP_SAME:
        assert name in _services(on), name
        assert _services(on)[name] == _services(off)[name], f"{name} changed with the switch"
    for name in SIDECARS:
        assert name in _services(on), name
        assert _without_seed(_services(on)[name]) == _without_seed(_services(off)[name]), name


def test_ha_sidecars_get_the_seed(ha) -> None:
    off, on = ha
    for name in SIDECARS:
        assert _env_of(_services(on)[name]).get("SWG_OWN_MONITORING") == "1", name
        assert _env_of(_services(off)[name]).get("SWG_OWN_MONITORING") == "0", name


def test_ha_switch_adds_no_port_and_binds_no_wildcard(ha) -> None:
    off, on = ha
    _assert_binds(off)
    _assert_binds(on)
    assert _published(on) <= _published(off)
    gone = {p for p in _published(off) - _published(on)}
    assert {p[0] for p in gone} <= MONITORING_SET, sorted(gone)


def test_standard_switch_changes_nothing_but_the_seed(base_env) -> None:
    off = _lab("standard", base_env)
    on = _lab("standard", _with(base_env, SWG_OWN_MONITORING="1"))
    assert set(_services(on)) == set(_services(off))
    assert not MONITORING_SET & set(_services(off))
    for name, spec in _services(off).items():
        assert _without_seed(_services(on)[name]) == _without_seed(spec), name
    _assert_binds(on)
    assert _published(on) == _published(off)


def test_community_switch_changes_nothing_but_the_seed(base_env) -> None:
    off = _community(base_env)
    on = _community(_with(base_env, SWG_OWN_MONITORING="1"))
    assert set(_services(on)) == set(_services(off))
    assert not MONITORING_SET & set(_services(off))
    for name, spec in _services(off).items():
        assert _without_seed(_services(on)[name]) == _without_seed(spec), name
    _assert_binds(on)
    assert _published(on) == _published(off)


@pytest.mark.parametrize("name", ["community", "lab-standard", "lab-ha", "lite", "lab-lite"])
def test_the_seed_reaches_every_sidecar_but_never_lite(base_env, name: str) -> None:
    def render(env):
        if name in ("community", "lite"):
            return _community(env, pack=name)
        return _lab(name.removeprefix("lab-"), env)

    for switch in ("0", "1"):
        env = base_env if switch == "0" else _with(base_env, SWG_OWN_MONITORING="1")
        services = _services(render(env))
        sidecars = [n for n in SIDECARS if n in services]
        assert sidecars, (name, sorted(services))
        if name in ("lite", "lab-lite"):
            got = {n: _env_of(s)["SWG_OWN_MONITORING"] for n, s in services.items() if "SWG_OWN_MONITORING" in _env_of(s)}
            assert got == {}, f"Lite is frozen: {name} renders the W9-6 seed {got}"
        else:
            for n in sidecars:
                assert _env_of(services[n]).get("SWG_OWN_MONITORING") == switch, (name, n, switch)


@pytest.mark.parametrize("layout", ["ha", "standard", "community"])
def test_prometheus_retention_is_never_changed_by_the_switch(base_env, layout: str) -> None:
    def render(env):
        return _community(env) if layout == "community" else _lab(layout, env)

    ref = _services(render(base_env))["prometheus_ha"]
    for extra in ({"SWG_OWN_MONITORING": "1"}, {"SWG_OWN_MONITORING": "1", "SWG_METRICS_PUSH_ENABLED": "1"}):
        got = _services(render(_with(base_env, **extra)))["prometheus_ha"]
        assert got.get("command") == ref.get("command"), (layout, extra)
        assert got == ref, (layout, extra)


# --- deploy: lib-modules prune path ------------------------------------------------------------------


def _prune(tmp_path: Path, *, switch: str | None, modules: str = "") -> list[str]:
    log = tmp_path / "compose.log"
    log.write_text("", encoding="utf-8")
    stub = tmp_path / "compose-stub"
    stub.write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >>"{log}"\n', encoding="utf-8")
    stub.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in {"SWG_OWN_MONITORING", "AMASTAN_MODULES_FILE", "SWG_PACK"}}
    env["AMASTAN_MODULES_FILE"] = str(tmp_path / "no-operator-modules.yaml")
    if switch is not None:
        env["SWG_OWN_MONITORING"] = switch
    script = (
        f'source "{ROOT}/scripts/appliance/lib-modules.sh"; HA_COMPOSE="{stub}"; '
        f'amastan_stop_module_services_off ha "{modules}"; '
        'if amastan_module_enabled obs_full; then echo OBS_ON; else echo OBS_OFF; fi'
    )
    proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=ROOT, timeout=120)
    assert proc.returncode == 0, proc.stderr
    return [*log.read_text(encoding="utf-8").splitlines(), proc.stdout.strip().splitlines()[-1], proc.stderr]


def test_deploy_prune_stops_exactly_the_set_when_on(tmp_path: Path) -> None:
    *calls, obs, stderr = _prune(tmp_path, switch="1")
    assert obs == "OBS_OFF"
    assert len(calls) == 1, calls
    verb, names = calls[0].split()[:3], calls[0].split()[3:]
    assert verb == ["rm", "-s", "-f"], calls
    assert set(names) == MONITORING_SET, names
    assert "use my monitoring" in stderr.lower()


def test_deploy_prune_does_nothing_when_off(tmp_path: Path) -> None:
    *calls, obs, _stderr = _prune(tmp_path, switch=None)
    assert obs == "OBS_ON"
    assert calls == [], calls



# --- ruling W9-6 P3-FOLD: a failed deploy prune is reported, never swallowed ------------------------


def _prune_rc(tmp_path: Path, *, switch: str | None, modules: str = "", fail: bool) -> subprocess.CompletedProcess:
    """amastan_stop_module_services_off with a compose stub that fails like a real `rm -s -f` would."""
    log = tmp_path / "compose.log"
    log.write_text("", encoding="utf-8")
    stub = tmp_path / "compose-stub"
    tail = 'echo "Error response from daemon: stub refused" >&2; exit 1\n' if fail else ""
    stub.write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >>"{log}"\n{tail}', encoding="utf-8")
    stub.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in {"SWG_OWN_MONITORING", "AMASTAN_MODULES_FILE", "SWG_PACK"}}
    env["AMASTAN_MODULES_FILE"] = str(tmp_path / "no-operator-modules.yaml")
    if switch is not None:
        env["SWG_OWN_MONITORING"] = switch
    script = (
        f'source "{ROOT}/scripts/appliance/lib-modules.sh"; HA_COMPOSE="{stub}"; '
        f'rc=0; amastan_stop_module_services_off ha "{modules}" || rc=$?; echo "RC=${{rc}}"'
    )
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=ROOT, timeout=120)


def test_a_failing_deploy_prune_is_reported_not_swallowed(tmp_path: Path) -> None:
    proc = _prune_rc(tmp_path, switch="1", fail=True)
    assert proc.stdout.strip().splitlines()[-1] != "RC=0", (proc.stdout, proc.stderr)
    err = proc.stderr
    assert "stub refused" in err, err  # compose's own error is shown, not sent to /dev/null
    assert "not applied" in err and "use my monitoring" in err.lower(), err
    for name in MONITORING_SET:
        assert name in err, (name, err)


def test_a_working_deploy_prune_still_returns_0(tmp_path: Path) -> None:
    proc = _prune_rc(tmp_path, switch="1", fail=False)
    assert proc.stdout.strip().splitlines()[-1] == "RC=0", (proc.stdout, proc.stderr)
    proc = _prune_rc(tmp_path, switch=None, fail=True)  # nothing to prune: compose is not called
    assert proc.stdout.strip().splitlines()[-1] == "RC=0", (proc.stdout, proc.stderr)
    assert (tmp_path / "compose.log").read_text(encoding="utf-8") == ""


def test_a_resolver_failure_in_the_deploy_prune_is_reported(tmp_path: Path) -> None:
    proc = _prune_rc(tmp_path, switch="1", modules="core,no_such_module", fail=False)
    assert proc.stdout.strip().splitlines()[-1] != "RC=0", (proc.stdout, proc.stderr)
    assert "not applied" in proc.stderr, proc.stderr
    assert (tmp_path / "compose.log").read_text(encoding="utf-8") == ""


def test_the_ha_deploy_fails_when_the_prune_fails() -> None:
    """deploy-lab-appliance-ha.sh deploys, so it is read: the prune is not `|| true`; its exit is kept,
    the rest of the deploy still runs (the stack stays whole), and the deploy then ends non-zero with
    words naming "not applied". Health says the same on its own (it probes what should be stopped)."""
    lines = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8").splitlines()
    start = lines.index("deploy_ha_on_appliance() {")
    end = next(i for i in range(start, len(lines)) if lines[i] == "}")
    body = lines[start:end]
    calls = [ln.strip() for ln in body if ln.strip().startswith("amastan_stop_module_services_off ")]
    assert calls == [
        'amastan_stop_module_services_off "${SWG_LAYOUT:-ha}" "${SWG_DEPLOY_MODULES:-}" || module_prune_rc=$?'
    ], calls
    call_at = next(i for i, ln in enumerate(body) if ln.strip().startswith("amastan_stop_module_services_off "))
    assert "module_prune_rc=0" in [ln.strip() for ln in body[:call_at]]
    tail = [ln.strip() for ln in body[-4:]]
    assert tail[0] == "if ((module_prune_rc != 0)); then", tail
    assert "not applied" in tail[1] and tail[1].startswith('echo "ERROR:') and tail[1].endswith(">&2"), tail
    assert tail[2] == "return 1" and tail[3] == "fi", tail


# --- deploy: a resolver refusal stops the deploy (ruling Q3) -----------------------------------------


def _clean_env(tmp_path: Path, switch: str | None, operator_file: Path | None = None) -> dict[str, str]:
    drop = {"SWG_OWN_MONITORING", "AMASTAN_MODULES_FILE", "SWG_PACK", "SWG_DEPLOY_MODULES", "AMASTAN_COMMUNITY_MODULES"}
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env["AMASTAN_MODULES_FILE"] = str(operator_file or tmp_path / "no-operator-modules.yaml")
    if switch is not None:
        env["SWG_OWN_MONITORING"] = switch
    return env


def _apply_modules(
    tmp_path: Path, *, switch: str | None, modules: str, operator_file: Path | None = None
) -> subprocess.CompletedProcess:
    env = _clean_env(tmp_path, switch, operator_file)
    script = (
        "set -euo pipefail; "
        f'source "{ROOT}/scripts/appliance/lib-modules.sh"; HA_COMPOSE="docker compose"; '
        f'amastan_apply_modules_to_compose ha "{modules}"; echo "APPLIED ${{HA_COMPOSE}}"'
    )
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=ROOT, timeout=120)


def test_deploy_stops_when_the_switch_meets_modules_naming_obs_full(tmp_path: Path) -> None:
    """``eval "$(resolver)"`` ignores the resolver's exit status; the refusal must reach the deploy."""
    proc = _apply_modules(tmp_path, switch="1", modules="core,dlp,obs_full")
    assert proc.returncode == 3, (proc.returncode, proc.stdout, proc.stderr)
    assert "APPLIED" not in proc.stdout
    assert "SWG_OWN_MONITORING=1" in proc.stderr and "--modules" in proc.stderr


def test_deploy_stops_on_any_resolver_error(tmp_path: Path) -> None:
    proc = _apply_modules(tmp_path, switch=None, modules="core,no_such_module")
    assert proc.returncode != 0 and "APPLIED" not in proc.stdout, (proc.returncode, proc.stdout)
    assert "unknown module" in proc.stderr


def test_deploy_still_applies_without_a_conflict(tmp_path: Path) -> None:
    proc = _apply_modules(tmp_path, switch="1", modules="")
    assert proc.returncode == 0, proc.stderr
    assert "APPLIED" in proc.stdout and "mod-obs_full" not in proc.stdout


def test_deploy_stops_when_the_switch_meets_modules_yaml_enabling_obs_full(tmp_path: Path) -> None:
    """Ruling R3: the operator's saved list (/etc/amastan/modules.yaml) is refused like --modules."""
    op = tmp_path / "modules.yaml"
    op.write_text("enabled: [core, dlp, obs_full]\n", encoding="utf-8")
    proc = _apply_modules(tmp_path, switch="1", modules="", operator_file=op)
    assert proc.returncode == 3, (proc.returncode, proc.stdout, proc.stderr)
    assert "APPLIED" not in proc.stdout
    assert "SWG_OWN_MONITORING=1" in proc.stderr and str(op) in proc.stderr and "obs_full" in proc.stderr


# --- ruling R3: an unknown module id stops every deploy entry ------------------------------------------
# The entries that build the compose argv: deploy-appliance.sh (standard and the HA wrapper; only
# --print-compose is run here, it prints the argv and exits), lib-community-compose.sh exactly as
# appliance-cli internal/stackenv/compose.go runs it (an `&&` list, where errexit is off), and
# deploy-lab-appliance-ha.sh (read, never run: it deploys).

UNKNOWN = "core,no_such_module"


def _deploy_print(tmp_path: Path, layout: str, modules: str, switch: str | None = None) -> subprocess.CompletedProcess:
    cmd = [str(ROOT / "scripts/appliance/deploy-appliance.sh"), "--layout", layout, "--modules", modules, "--print-compose"]
    env = _clean_env(tmp_path, switch)
    return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=ROOT, timeout=120)


@pytest.mark.parametrize("layout", ["standard", "ha"])
def test_unknown_module_stops_deploy_appliance(tmp_path: Path, layout: str) -> None:
    ok = _deploy_print(tmp_path, layout, "core,dlp")
    assert ok.returncode == 0 and "docker compose" in ok.stdout, (ok.returncode, ok.stderr)
    proc = _deploy_print(tmp_path, layout, UNKNOWN)
    assert proc.returncode != 0, (proc.returncode, proc.stdout)
    assert "docker compose" not in proc.stdout, "an argv was printed after the resolver refused"
    assert "unknown module" in proc.stderr and "no_such_module" in proc.stderr


def test_deploy_appliance_refuses_the_q3_conflict(tmp_path: Path) -> None:
    proc = _deploy_print(tmp_path, "ha", "core,dlp,obs_full", switch="1")
    assert proc.returncode == 3, (proc.returncode, proc.stdout, proc.stderr)
    assert "docker compose" not in proc.stdout


def _community_argv(tmp_path: Path, modules: str, switch: str | None = None) -> subprocess.CompletedProcess:
    env = _clean_env(tmp_path, switch)
    env.update(
        AMASTAN_COMMUNITY_PACK="community",
        AMASTAN_COMMUNITY_SKU_FILE=str(ROOT / "config/sku/community.env"),
        ADMIN_UI_SCHEME="http",
        AMASTAN_ADMIN_UI_SCHEME_DEFAULT="http",
    )
    if modules:
        env["AMASTAN_COMMUNITY_MODULES"] = modules
    # The exact command of appliance-cli internal/stackenv/compose.go (communityComposeAndModules).
    script = (
        "source scripts/release/lib-community-compose.sh && amastan_community_compose_argv && printf '\\n' "
        "&& amastan_community_modules_enabled"
    )
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=ROOT, timeout=120)


def test_unknown_module_stops_the_community_argv(tmp_path: Path) -> None:
    ok = _community_argv(tmp_path, "")
    assert ok.returncode == 0 and ok.stdout.startswith("docker compose"), (ok.returncode, ok.stderr)
    proc = _community_argv(tmp_path, UNKNOWN)
    assert proc.returncode != 0, (proc.returncode, proc.stdout)
    assert "docker compose" not in proc.stdout, "Setup would save an argv after the resolver refused"
    assert "unknown module" in proc.stderr


def test_the_community_argv_refuses_the_q3_conflict(tmp_path: Path) -> None:
    proc = _community_argv(tmp_path, "core,obs_full", switch="1")
    assert proc.returncode == 3, (proc.returncode, proc.stdout, proc.stderr)
    assert "docker compose" not in proc.stdout


def test_the_ha_deploy_calls_the_module_step_where_a_failure_stops_it() -> None:
    """deploy-lab-appliance-ha.sh deploys, so it is read: the module step is a plain command inside
    deploy_ha_on_appliance, which turns errexit on, and that function is called as a plain command
    (not in `$(...)`, `if`, `&&` or `||`, where errexit is off). So the resolver's refusal stops it."""
    lines = (ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8").splitlines()
    start = lines.index("deploy_ha_on_appliance() {")
    end = next(i for i in range(start, len(lines)) if lines[i] == "}")
    body = lines[start:end]
    assert body[1].strip() == "set -euo pipefail", body[:3]
    calls = [ln for ln in body if "amastan_apply_modules_to_compose" in ln]
    assert calls == ['    amastan_apply_modules_to_compose "${SWG_LAYOUT:-ha}" "${SWG_DEPLOY_MODULES:-}"'], calls
    callers = [ln.strip() for ln in lines[end:] if "deploy_ha_on_appliance" in ln]
    assert callers == ["deploy_ha_on_appliance"], callers
