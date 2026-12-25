"""W9-SEC1: the root-side starts honour an AMASTAN_* override only under the disposable-VM marker.

W9-1 gated the paths its own work added (amastan-test-env-vars.list, the marker switch of
scripts/productization/amastan-test-env.sh, the gated calls). The reads that predate it
(reports/w9-sec1-env-overrides.md) are gated here the same way, or have a fixed value when nothing
needs them:

1. amastan-stack-up: the preload manifest, its stamp, the bundle directory and its own Python;
   the prepare library: its waits, the CA followers' state directory; the token lifetimes are
   fixed (nothing sets them).
2. The host firewall: runtime env, setup.done, state directory, lab marker, systemctl;
   amastan-wait-online: runtime env, networkd directory, the wait-online program.
3. amastan-ca-activated and amastan-token-renew: the root, runtime, docker, library and systemctl
   they use before (or instead of) the library; lib-provision.sh: Docker's daemon.json.
4. The programs the start runs (python3, docker, zstd) are fixed absolute paths, the ones the
   image's packages install; a bare `docker` in SWG_COMPOSE_CMD is the fixed docker.
5. The community compose helper reads the switches from its own tree's .env, never from a root the
   environment names.
6. apply-metrics-push.sh writes the stack .env 0600 and keeps its owner (or changes nothing).

Without the marker each case shows the value ignored and the fixed one used (nothing the test
named runs or is written); with the marker (tests/productization/with_disposable_marker.sh) the
test value is used.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts/productization/amastan-test-env.sh"
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"
STACK_UP = ROOT / "packaging/image/files/amastan-stack-up"
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
FW = ROOT / "packaging/host/firewall/amastan-host-firewall.sh"
CA_ACTIVATED = "packaging/image/files/amastan-ca-activated"
TOKEN_RENEW = "packaging/image/files/amastan-token-renew"
WAIT_ONLINE = "packaging/host/firewall/amastan-wait-online"
PROVISION = "packaging/image/scripts/lib-provision.sh"
COMMUNITY_COMPOSE = ROOT / "scripts/release/lib-community-compose.sh"
METRICS_PUSH = "scripts/appliance/apply-metrics-push.sh"

# Fixed paths a without-marker case would otherwise reach on this host.
HOST_FIXED = ("/opt/amastan", "/etc/amastan/runtime.env", "/etc/amastan/setup.done", "/var/lib/amastan")


def _no_marker() -> None:
    probe = subprocess.run(["bash", "-c", 'source "$1" && amastan_prod_disposable_marker_valid', "bash", str(HELPER)])
    if probe.returncode == 0:
        pytest.fail("this host has a valid disposable-VM marker: the without-marker case cannot verify here")
    for p in HOST_FIXED:
        if Path(p).exists():
            pytest.fail(f"{p} exists on this host: a fixed path would reach an installed appliance file")


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AMASTAN_", "SWG_"))}
    env["PATH"] = "/usr/bin:/bin"
    env.update(extra)
    return env


def _run(argv: list[str], env: dict[str, str], *, marker: bool = False, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(([str(WITH_MARKER)] if marker else []) + argv, env=env, capture_output=True, text=True,
                          timeout=timeout, check=False)


def _tree(tmp_path: Path, rel: str, subs: tuple[tuple[str, str], ...] = ()) -> Path:
    """A copy of the shipped file REL at the same place in a tree that also holds the shared test-env
    helper (the file's own-tree lookup finds it, as in a source checkout), each SUBS fixed value
    replaced by a test one: every one must match exactly once."""
    tree = tmp_path / "tree"
    dst = tree / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    text = (ROOT / rel).read_text(encoding="utf-8")
    for old, new in subs:
        assert text.count(old) == 1, f"{rel}: {old!r} found {text.count(old)} times"
        text = text.replace(old, new)
    dst.write_text(text, encoding="utf-8")
    dst.chmod(0o755)
    helper = tree / "scripts/productization/amastan-test-env.sh"
    helper.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(HELPER, helper)
    return dst


def _exe(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _ignored(stderr: str, name: str) -> bool:
    return f"{name} from the environment ignored" in stderr


def _code(path: Path) -> list[str]:
    return ["" if line.lstrip().startswith("#") else line for line in path.read_text(encoding="utf-8").splitlines()]


# ---------- 1. amastan-stack-up and the prepare library ----------

STACK_NAMES = ("AMASTAN_STACK_MANIFEST", "AMASTAN_STACK_LOADED_STAMP", "AMASTAN_STACK_IMAGES_DIR", "AMASTAN_STACK_PYTHON")


def test_the_stack_start_ignores_test_image_paths_and_python_without_the_marker(tmp_path: Path) -> None:
    _no_marker()
    env = _env(**{n: str(tmp_path / n.lower()) for n in STACK_NAMES})
    proc = _run(["bash", str(STACK_UP)], env)
    assert proc.returncode != 0 and "missing /etc/amastan/runtime.env" in proc.stderr, proc.stderr[-1500:]
    for n in STACK_NAMES:
        assert _ignored(proc.stderr, n), (n, proc.stderr[-1500:])


def test_the_stack_start_honours_test_image_paths_and_python_with_the_marker(tmp_path: Path) -> None:
    env = _env(**{n: str(tmp_path / n.lower()) for n in STACK_NAMES})
    proc = _run(["bash", str(STACK_UP)], env, marker=True)
    assert "missing /etc/amastan/runtime.env" in proc.stderr, proc.stderr[-1500:]
    for n in STACK_NAMES:
        assert not _ignored(proc.stderr, n), (n, proc.stderr[-1500:])


LIB_GATED = {  # name -> (variable, fixed value)
    "AMASTAN_STACK_WASM_TIMEOUT": ("STACK_PREP_WASM_TIMEOUT", "600"),
    "AMASTAN_STACK_POLL_SECONDS": ("STACK_PREP_POLL", "5"),
    "AMASTAN_STACK_ENVOY_WAIT_SECONDS": ("STACK_PREP_ENVOY_WAIT", "180"),
    "AMASTAN_STACK_WAIT_PROGRESS_SECONDS": ("STACK_PREP_WAIT_PROGRESS", "30"),
    "AMASTAN_CA_FOLLOWERS_STATE_DIR": ("PREP_FOLLOWERS_STATE_DIR", "/run/amastan"),
}
LIB_FIXED = {  # nothing sets them: no override at all, marker or not
    "AMASTAN_CLASSIFY_JWT_DAYS": ("STACK_PREP_CLASSIFY_DAYS", "365"),
    "AMASTAN_SERVICE_TOKEN_DAYS": ("STACK_PREP_TOKEN_DAYS", "365"),
    "AMASTAN_TOKEN_RENEW_DAYS": ("STACK_PREP_RENEW_DAYS", "30"),
}


def _lib(tmp_path: Path, env: dict[str, str], body: str, *, marker: bool = False) -> subprocess.CompletedProcess[str]:
    return _run(["bash", "-c", 'set -euo pipefail; ROOT=$1; log() { echo "log: $*" >&2; }; '
                 'die() { echo "die: $*" >&2; exit 1; }; source "$2"; ' + body, "bash", str(tmp_path), str(LIB)],
                env, marker=marker)


def _lib_values(stdout: str) -> dict[str, str]:
    return dict(line.split("=", 1) for line in stdout.splitlines() if "=" in line)


PRINT_LIB = 'for v in ' + " ".join(v for v, _ in {**LIB_GATED, **LIB_FIXED}.values()) + '; do printf "%s=%s\\n" "$v" "${!v}"; done'


def test_the_library_ignores_its_test_waits_and_state_dir_without_the_marker(tmp_path: Path) -> None:
    _no_marker()
    proc = _lib(tmp_path, _env(**dict.fromkeys({**LIB_GATED, **LIB_FIXED}, "7")), PRINT_LIB)
    assert proc.returncode == 0, proc.stderr[-1500:]
    got = _lib_values(proc.stdout)
    for name, (var, fixed) in {**LIB_GATED, **LIB_FIXED}.items():
        assert got.get(var) == fixed, (name, got)
    for name in LIB_GATED:
        assert _ignored(proc.stderr, name), (name, proc.stderr[-1500:])


def test_the_library_honours_its_test_waits_with_the_marker_and_never_a_token_lifetime(tmp_path: Path) -> None:
    proc = _lib(tmp_path, _env(**dict.fromkeys({**LIB_GATED, **LIB_FIXED}, "7")), PRINT_LIB, marker=True)
    assert proc.returncode == 0, proc.stderr[-1500:]
    got = _lib_values(proc.stdout)
    for name, (var, _fixed) in LIB_GATED.items():
        assert got.get(var) == "7", (name, got)
    for name, (var, fixed) in LIB_FIXED.items():
        assert got.get(var) == fixed, (name, got)


@pytest.mark.parametrize("var", [v for v, _ in LIB_GATED.values()])
def test_a_file_sourced_later_cannot_move_a_resolved_wait(tmp_path: Path, var: str) -> None:
    _no_marker()
    proc = _lib(tmp_path, _env(), f"{var}=1; echo moved")
    assert proc.returncode != 0 and "moved" not in proc.stdout
    assert f"{var}: readonly variable" in proc.stderr, proc.stderr[-1500:]


# ---------- 2. the host firewall and amastan-wait-online ----------

FW_NAMES = ("AMASTAN_RUNTIME_ENV", "AMASTAN_SETUP_DONE", "AMASTAN_HOST_FIREWALL_STATE_DIR", "AMASTAN_LAB_MARKER",
            "AMASTAN_FW_SYSTEMCTL")


def _fw_env(tmp_path: Path) -> dict[str, str]:
    rt = tmp_path / "rt.env"
    rt.write_text("SWG_MGMT_IP='192.0.2.10'\nSWG_DATA_IP='192.0.2.11'\nADMIN_UI_SCHEME='https'\n", encoding="utf-8")
    (tmp_path / "setup.done").write_text("", encoding="utf-8")
    systemctl = _exe(tmp_path / "test-systemctl", f': >"{tmp_path}/systemctl-ran"\n')
    return _env(AMASTAN_RUNTIME_ENV=str(rt), AMASTAN_SETUP_DONE=str(tmp_path / "setup.done"),
                AMASTAN_HOST_FIREWALL_STATE_DIR=str(tmp_path / "state"), AMASTAN_LAB_MARKER=str(tmp_path / "no-lab"),
                AMASTAN_FW_SYSTEMCTL=str(systemctl))


def test_the_host_firewall_ignores_its_test_paths_without_the_marker(tmp_path: Path) -> None:
    _no_marker()
    proc = _run(["bash", str(FW), "render"], _fw_env(tmp_path))
    for n in FW_NAMES:
        assert _ignored(proc.stderr, n), (n, proc.stderr[-1500:])
    assert "192.0.2.10" not in proc.stdout, "the rules were rendered from the test runtime env"


def test_the_host_firewall_honours_its_test_paths_with_the_marker(tmp_path: Path) -> None:
    proc = _run(["bash", str(FW), "render"], _fw_env(tmp_path), marker=True)
    for n in FW_NAMES:
        assert not _ignored(proc.stderr, n), (n, proc.stderr[-1500:])


def test_a_test_systemctl_alone_never_allows_the_recovery_step() -> None:
    """recovery_allowed() let any AMASTAN_FW_SYSTEMCTL through; now only a systemctl that the gate
    resolved to something other than the fixed one (a test one, under the marker)."""
    body = re.search(r"(?ms)^recovery_allowed\(\) \{\n(.*?)^\}", FW.read_text(encoding="utf-8"))
    assert body, "recovery_allowed() not found"
    assert "AMASTAN_FW_SYSTEMCTL" not in body.group(1), body.group(1)


def _wait_online(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    fixed = _exe(tmp_path / "fixed-wait-online", 'echo "FIXED $*"\n')
    test_bin = _exe(tmp_path / "test-wait-online", 'echo "TEST $*"\n')
    script = _tree(tmp_path, WAIT_ONLINE, (("/usr/lib/systemd/systemd-networkd-wait-online", str(fixed)),))
    rt = tmp_path / "rt.env"
    rt.write_text("SWG_MGMT_IP='192.0.2.10'\n", encoding="utf-8")
    nd = tmp_path / "networkd"
    nd.mkdir()
    (nd / "10-eth9.network").write_text("[Match]\nName=eth9\n[Network]\nAddress=192.0.2.10/24\n", encoding="utf-8")
    return script, _env(AMASTAN_RUNTIME_ENV=str(rt), AMASTAN_NETWORKD_DIR=str(nd), AMASTAN_WAIT_ONLINE_BIN=str(test_bin))


def test_wait_online_runs_the_fixed_program_without_the_marker(tmp_path: Path) -> None:
    _no_marker()
    script, env = _wait_online(tmp_path)
    proc = _run(["bash", str(script)], env)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert proc.stdout.strip() == "FIXED --any --timeout=30", proc.stdout
    for n in ("AMASTAN_RUNTIME_ENV", "AMASTAN_NETWORKD_DIR", "AMASTAN_WAIT_ONLINE_BIN"):
        assert _ignored(proc.stderr, n), (n, proc.stderr[-1500:])


def test_wait_online_honours_its_test_paths_with_the_marker(tmp_path: Path) -> None:
    script, env = _wait_online(tmp_path)
    proc = _run(["bash", str(script)], env, marker=True)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert proc.stdout.strip() == "TEST -i eth9:routable --timeout=30", proc.stdout


# ---------- 3. amastan-ca-activated, amastan-token-renew, lib-provision.sh ----------


def test_ca_activated_ignores_a_test_root_runtime_docker_and_library_without_the_marker(tmp_path: Path) -> None:
    _no_marker()
    lib = _exe(tmp_path / "poison-lib.sh", f': >"{tmp_path}/lib-sourced"\n')
    rt = tmp_path / "rt.env"
    rt.write_text(f"SWG_COMPOSE_CMD='{tmp_path}/docker compose -p p'\n", encoding="utf-8")
    env = _env(AMASTAN_STACK_ROOT=str(tmp_path), AMASTAN_STACK_RUNTIME=str(rt), AMASTAN_STACK_DOCKER=str(tmp_path / "docker"),
               AMASTAN_STACK_PREPARE_LIB=str(lib))
    proc = _run(["bash", str(ROOT / CA_ACTIVATED)], env)
    assert proc.returncode != 0 and "missing /etc/amastan/runtime.env" in proc.stderr, proc.stderr[-1500:]
    for n in ("AMASTAN_STACK_ROOT", "AMASTAN_STACK_RUNTIME", "AMASTAN_STACK_DOCKER", "AMASTAN_STACK_PREPARE_LIB"):
        assert _ignored(proc.stderr, n), (n, proc.stderr[-1500:])
    assert not (tmp_path / "lib-sourced").exists()


def test_token_renew_ignores_a_test_root_library_and_systemctl_without_the_marker(tmp_path: Path) -> None:
    _no_marker()
    (tmp_path / "config/generated").mkdir(parents=True)
    (tmp_path / "config/generated/wasm_plugin_config.json").write_text('{"classify_jwt": "x.e30.x"}\n', encoding="utf-8")
    (tmp_path / "setup.done").write_text("", encoding="utf-8")
    lib = _exe(tmp_path / "poison-lib.sh", f': >"{tmp_path}/lib-sourced"\nprep_jwt_days_left() {{ echo 0; }}\nSTACK_PREP_RENEW_DAYS=30\n')
    systemctl = _exe(tmp_path / "test-systemctl", f': >"{tmp_path}/systemctl-ran"\n')
    env = _env(AMASTAN_ROOT=str(tmp_path), AMASTAN_STACK_PREPARE_LIB=str(lib), AMASTAN_SYSTEMCTL=str(systemctl))
    # Setup is done in this copy (its fixed setup.done is this test's), so the job goes on to the root.
    job = _tree(tmp_path / "t", TOKEN_RENEW, (("AMASTAN_SETUP_DONE /etc/amastan/setup.done)",
                                             f"AMASTAN_SETUP_DONE {tmp_path / 'setup.done'})"),))
    proc = _run(["bash", str(job)], env)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "no generated Wasm config yet" in proc.stdout, proc.stdout
    for n in ("AMASTAN_ROOT", "AMASTAN_STACK_PREPARE_LIB", "AMASTAN_SYSTEMCTL"):
        assert _ignored(proc.stderr, n), (n, proc.stderr[-1500:])
    assert not (tmp_path / "lib-sourced").exists() and not (tmp_path / "systemctl-ran").exists()


def test_token_renew_ignores_a_test_setup_done_without_the_marker(tmp_path: Path) -> None:
    """RULING (CTO) W9-SEC1 R1: AMASTAN_SETUP_DONE goes through W9-1's gate. Here the test file says
    Setup is done; the fixed /etc/amastan/setup.done does not exist on this host, so the job stops."""
    _no_marker()
    (tmp_path / "setup.done").write_text("", encoding="utf-8")
    proc = _run(["bash", str(ROOT / TOKEN_RENEW)], _env(AMASTAN_SETUP_DONE=str(tmp_path / "setup.done")))
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert _ignored(proc.stderr, "AMASTAN_SETUP_DONE"), proc.stderr[-1500:]
    assert "setup not done: nothing to renew" in proc.stdout + proc.stderr, proc.stdout + proc.stderr


def test_token_renew_honours_a_test_setup_done_with_the_marker(tmp_path: Path) -> None:
    (tmp_path / "setup.done").write_text("", encoding="utf-8")
    proc = _run(["bash", str(ROOT / TOKEN_RENEW)], _env(AMASTAN_SETUP_DONE=str(tmp_path / "setup.done")), marker=True)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "setup not done" not in proc.stdout + proc.stderr, proc.stdout + proc.stderr


def _provision(tmp_path: Path) -> tuple[Path, dict[str, str], Path, Path]:
    fixed = tmp_path / "fixed" / "daemon.json"
    test_json = tmp_path / "test" / "daemon.json"
    lib = _tree(tmp_path, PROVISION, (("AMASTAN_DOCKER_DAEMON_JSON /etc/docker/daemon.json)",
                                       f"AMASTAN_DOCKER_DAEMON_JSON {fixed})"),))
    bin_ = tmp_path / "bin"
    for name in ("systemctl", "docker"):
        _exe(bin_ / name, "exit 0\n")
    return lib, _env(PATH=f"{bin_}:/usr/bin:/bin", AMASTAN_DOCKER_DAEMON_JSON=str(test_json)), fixed, test_json


def test_lib_provision_writes_the_fixed_daemon_json_without_the_marker(tmp_path: Path) -> None:
    _no_marker()
    lib, env, fixed, test_json = _provision(tmp_path)
    proc = _run(["bash", "-c", 'source "$1"; amastan_docker_pin_address_pools --no-restart', "bash", str(lib)], env)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert fixed.is_file() and not test_json.exists(), (fixed.exists(), test_json.exists())
    assert _ignored(proc.stderr, "AMASTAN_DOCKER_DAEMON_JSON"), proc.stderr[-1500:]


def test_lib_provision_honours_a_test_daemon_json_with_the_marker(tmp_path: Path) -> None:
    lib, env, fixed, test_json = _provision(tmp_path)
    proc = _run(["bash", "-c", 'source "$1"; amastan_docker_pin_address_pools --no-restart', "bash", str(lib)], env, marker=True)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert test_json.is_file() and not fixed.exists()


# ---------- 4. fixed programs ----------


def _stack_tree(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    """A copy of amastan-stack-up on a test root, runtime, state and fixed docker. The prepare
    library of that root records the compose argv the start built and ends the start there."""
    root = tmp_path / "root"
    state = tmp_path / "state"
    fixed_docker = _exe(tmp_path / "fixed-docker", f'echo "FIXED $*" >>"{tmp_path}/calls"\n')
    _exe(tmp_path / "bin/docker", f'echo "PATH $*" >>"{tmp_path}/calls"\n')
    rt = tmp_path / "runtime.env"
    rt.write_text("SWG_COMPOSE_CMD='docker compose -p amastan-community -f docker-compose.yml'\n", encoding="utf-8")
    _exe(root / "scripts/appliance/stack-prepare/lib-stack-prepare.sh",
         f'printf "%s\\n" "${{COMPOSE[@]}}" >"{tmp_path}/compose-argv"\nexit 0\n')
    script = _tree(tmp_path, "packaging/image/files/amastan-stack-up", (
        ("\n_STACK_FIXED_ROOT=/opt/amastan\n", f"\n_STACK_FIXED_ROOT={root}\n"),
        ("\n_STACK_FIXED_RUNTIME=/etc/amastan/runtime.env\n", f"\n_STACK_FIXED_RUNTIME={rt}\n"),
        ("\n_STACK_FIXED_DOCKER=/usr/bin/docker\n", f"\n_STACK_FIXED_DOCKER={fixed_docker}\n"),
        ("\n_STACK_FIXED_STATE=/var/lib/amastan\n", f"\n_STACK_FIXED_STATE={state}\n"),
    ))
    return script, fixed_docker, _env(PATH=f"{tmp_path / 'bin'}:/usr/bin:/bin")


def test_a_bare_docker_in_the_compose_command_is_the_fixed_docker(tmp_path: Path) -> None:
    _no_marker()
    script, fixed_docker, env = _stack_tree(tmp_path)
    proc = _run(["bash", str(script)], env)
    assert proc.returncode == 0, proc.stderr[-1500:]
    argv = (tmp_path / "compose-argv").read_text(encoding="utf-8").splitlines()
    assert argv[:2] == [str(fixed_docker), "compose"], argv
    assert "PATH " not in ((tmp_path / "calls").read_text(encoding="utf-8") if (tmp_path / "calls").exists() else "")


def _path_commands(line: str) -> list[str]:
    """python3, docker or zstd run by name on a shell line: in a $( ), or in command position
    once quoted text is blanked (a message that names docker is not a call)."""
    s = re.sub(r"'[^']*'", "''", line)
    found = re.findall(r"\$\(\s*(?:command -v\s+)?(python3|docker|zstd)\b", s)
    s = re.sub(r'"(?:\\.|[^"\\])*"', '""', s).strip()
    return found + re.findall(r"(?:^|[;&|(]|\bthen\b|\bdo\b)\s*(?:command -v\s+|exec\s+)?(python3|docker|zstd)\b", s)


@pytest.mark.parametrize("path", [STACK_UP, LIB], ids=["amastan-stack-up", "lib-stack-prepare"])
def test_the_start_runs_no_python3_docker_or_zstd_found_through_path(path: Path) -> None:
    hits = [f"{path.name}:{i + 1}: {line.strip()}" for i, line in enumerate(_code(path)) if _path_commands(line)]
    assert hits == [], "\n".join(hits)


def test_the_fixed_programs_are_absolute_and_installed_by_the_image() -> None:
    su = STACK_UP.read_text(encoding="utf-8")
    for line in ("_STACK_FIXED_DOCKER=/usr/bin/docker", "_STACK_FIXED_ZSTD=/usr/bin/zstd", "_STACK_FIXED_PYTHON=/usr/bin/python3"):
        assert re.search(rf"(?m)^{re.escape(line)}$", su), line
    assert re.search(r"(?m)^STACK_PREP_PYTHON=\$\(prep_test_gated_path AMASTAN_STACK_PYTHON /usr/bin/python3\)$",
                     LIB.read_text(encoding="utf-8"))
    # docker-ce-cli ships /usr/bin/docker and zstd /usr/bin/zstd (dpkg -S); /usr/bin/python3 is the
    # Ubuntu base's python3-minimal, which the image's own provisioners already run.
    packages = (ROOT / "packaging/image/package-set.txt").read_text(encoding="utf-8").split()
    for pkg in ("docker-ce-cli", "zstd"):
        assert pkg in packages, pkg


# ---------- 5. the community compose helper ----------


def test_the_community_compose_helper_reads_its_own_trees_env_only() -> None:
    hits = [line.strip() for line in _code(COMMUNITY_COMPOSE) if "AMASTAN_STACK_ROOT" in line]
    assert hits == [], hits


# ---------- 6. apply-metrics-push.sh keeps the stack .env private ----------


def _metrics_push(tmp_path: Path, chown_fails: bool = False) -> tuple[subprocess.CompletedProcess[str], Path]:
    tree = tmp_path / "tree"
    for rel in (METRICS_PUSH, "scripts/appliance/lib-runtime-env.sh", "scripts/productization/amastan-test-env.sh"):
        dst = tree / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, dst)
    bin_ = tmp_path / "bin"
    _exe(bin_ / "docker", f'echo "$*" >>"{tmp_path}/calls"\n')
    if chown_fails:
        _exe(bin_ / "chown", "echo 'chown: refused' >&2; exit 1\n")
    rt = tmp_path / "runtime.env"
    rt.write_text(f"SWG_COMPOSE_CMD='{bin_}/docker compose -p amastan -f docker-compose.yml'\n", encoding="utf-8")
    env_file = tree / ".env"
    env_file.write_text("REDIS_PASSWORD=fixture\nSWG_METRICS_PUSH_ENABLED=0\n", encoding="utf-8")
    env_file.chmod(0o644)
    # Round 2: the test runtime env (AMASTAN_RUNTIME_ENV_FORCE) is test-gated: the step runs under the marker.
    proc = _run(["bash", str(tree / METRICS_PUSH), "up", "metrics-push"],
                _env(PATH=f"{bin_}:/usr/bin:/bin", AMASTAN_RUNTIME_ENV_FORCE=str(rt)), marker=True)
    return proc, env_file


def test_apply_metrics_push_writes_the_env_0600_and_keeps_its_owner(tmp_path: Path) -> None:
    proc, env_file = _metrics_push(tmp_path)
    assert proc.returncode == 0, proc.stderr[-1500:]
    st = env_file.stat()
    assert stat.S_IMODE(st.st_mode) == 0o600, oct(st.st_mode)
    assert (st.st_uid, st.st_gid) == (os.getuid(), os.getgid())
    assert env_file.read_text(encoding="utf-8").splitlines() == ["REDIS_PASSWORD=fixture", "SWG_METRICS_PUSH_ENABLED=1"]
    assert not list(env_file.parent.glob(".env.*")), "a temporary file was left behind"


def test_apply_metrics_push_changes_nothing_when_it_cannot_keep_the_owner(tmp_path: Path) -> None:
    proc, env_file = _metrics_push(tmp_path, chown_fails=True)
    assert proc.returncode != 0, proc.stdout
    assert env_file.read_text(encoding="utf-8").splitlines() == ["REDIS_PASSWORD=fixture", "SWG_METRICS_PUSH_ENABLED=0"]
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o644
    assert not list(env_file.parent.glob(".env.*")), "a temporary file was left behind"
    assert not (tmp_path / "calls").exists(), "compose ran although the switch was not saved"


# ---------- 7. the agent packager the image ships has what it sources and reads ----------


def test_the_shipped_agent_packager_has_its_version_library_and_version_file() -> None:
    """package-swg-agent-windows.sh and build-swg-agent-msi.sh (shipped) source
    scripts/pilot/lib-swg-agent-version.sh, which reads ROOT/pilot-connector/VERSION; without either
    the shipped packager stops ("shipped SWG agent version is empty")."""
    allow = [line.strip() for line in (ROOT / "packaging/image/amastan-source-paths.txt").read_text(encoding="utf-8").splitlines()
             if line.strip() and not line.lstrip().startswith("#")]

    def shipped(rel: str) -> bool:
        return any(rel == e or (e.endswith("/") and rel.startswith(e)) for e in allow)

    for packager in ("scripts/pilot/package-swg-agent-windows.sh", "scripts/pilot/build-swg-agent-msi.sh"):
        assert shipped(packager), packager
        assert "scripts/pilot/lib-swg-agent-version.sh" in (ROOT / packager).read_text(encoding="utf-8"), packager
    lib = (ROOT / "scripts/pilot/lib-swg-agent-version.sh").read_text(encoding="utf-8")
    assert '"${root}/pilot-connector/VERSION"' in lib
    for rel in ("scripts/pilot/lib-swg-agent-version.sh", "pilot-connector/VERSION"):
        assert shipped(rel), f"{rel} is not in packaging/image/amastan-source-paths.txt"


# ---------- Round 2 (RULING (CTO) W9-SEC1 R1) ----------


def _stack_root_tree(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    """_stack_tree, its prepare library also recording the AMASTAN_STACK_ROOT compose would see
    (exported: compose interpolates compose/modules/goblin.yml's seccomp bind from it)."""
    script, _, env = _stack_tree(tmp_path)
    root = tmp_path / "root"
    rec = f'printenv AMASTAN_STACK_ROOT >"{tmp_path}/compose-root" || echo "(unset)" >"{tmp_path}/compose-root"\nexit 0\n'
    _exe(root / "scripts/appliance/stack-prepare/lib-stack-prepare.sh", rec)
    return script, root, env


def _compose_root(tmp_path: Path) -> str:
    return (tmp_path / "compose-root").read_text(encoding="utf-8").strip()


def test_compose_sees_the_starts_own_root_whatever_the_environment_says(tmp_path: Path) -> None:
    """goblin.yml binds ${AMASTAN_STACK_ROOT:-/opt/amastan}/third_party/goblin/.../neko-session.json:
    an inherited AMASTAN_STACK_ROOT must not reach compose. Without the marker it is the fixed root."""
    _no_marker()
    script, root, env = _stack_root_tree(tmp_path)
    proc = _run(["bash", str(script)], {**env, "AMASTAN_STACK_ROOT": str(tmp_path / "elsewhere")})
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert _ignored(proc.stderr, "AMASTAN_STACK_ROOT"), proc.stderr[-1500:]
    assert _compose_root(tmp_path) == str(root)


def test_compose_sees_the_starts_own_root_when_nothing_is_inherited(tmp_path: Path) -> None:
    _no_marker()
    script, root, env = _stack_root_tree(tmp_path)
    proc = _run(["bash", str(script)], env)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert _compose_root(tmp_path) == str(root), "compose falls back to /opt/amastan, not this start's root"


def test_with_the_marker_compose_sees_the_test_root(tmp_path: Path) -> None:
    script, _, env = _stack_root_tree(tmp_path)
    test_root = tmp_path / "test-root"
    shutil.copytree(tmp_path / "root", test_root)
    proc = _run(["bash", str(script)], {**env, "AMASTAN_STACK_ROOT": str(test_root)}, marker=True)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert _compose_root(tmp_path) == str(test_root)


def test_ca_activated_hands_compose_its_own_root_before_the_library_runs_compose() -> None:
    lines = _code(ROOT / CA_ACTIVATED)
    exports = [i for i, line in enumerate(lines) if line.strip() == "export AMASTAN_STACK_ROOT=$ROOT"]
    ro = [i for i, line in enumerate(lines) if re.match(r"^readonly .*\bROOT\b", line)]
    src = [i for i, line in enumerate(lines) if line.strip() == 'source "$LIB"']
    assert len(exports) == 1 and ro and src, (exports, ro, src)
    assert ro[0] < exports[0] < src[0], "the resolved readonly root is exported before the library is sourced"


VERIFY_LIB = "scripts/release/lib-verify-preloaded-images.sh"


def _verify_tree(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """_stack_tree with the real verify library at its root, a preload manifest and stamp at its
    state, a fixed python3 and docker that log and work, and a python3 and docker on PATH that log
    and fail."""
    script, _, _ = _stack_tree(tmp_path)
    root, state = tmp_path / "root", tmp_path / "state"
    for rel in (VERIFY_LIB, "scripts/release/lib-docker-image-bundle.sh"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, root / rel)
    (state / "images").mkdir(parents=True)
    (state / "preloaded-images-manifest.json").write_text('{"images": [{"image": "amastan/sidecar:t"}]}\n', encoding="utf-8")
    (state / "images/.preload-done").write_text("stamp\n", encoding="utf-8")
    py = _exe(tmp_path / "fixed-python3", f'echo "FIXED-PYTHON" >>"{tmp_path}/calls"\nexec /usr/bin/python3 "$@"\n')
    text = script.read_text(encoding="utf-8")
    assert text.count("\n_STACK_FIXED_PYTHON=/usr/bin/python3\n") == 1
    script.write_text(text.replace("\n_STACK_FIXED_PYTHON=/usr/bin/python3\n", f"\n_STACK_FIXED_PYTHON={py}\n"), encoding="utf-8")
    for name in ("python3", "docker"):
        _exe(tmp_path / "bin" / name, f'echo "PATH-{name} $*" >>"{tmp_path}/calls"\nexit 1\n')
    return script, _env(PATH=f"{tmp_path / 'bin'}:/usr/bin:/bin")


def test_the_verify_library_runs_the_starts_fixed_python_and_docker(tmp_path: Path) -> None:
    """The image check after the preload: python3 and docker are stack-up's fixed absolute paths,
    never the ones PATH finds."""
    _no_marker()
    script, env = _verify_tree(tmp_path)
    proc = _run(["bash", str(script)], env)
    calls = (tmp_path / "calls").read_text(encoding="utf-8") if (tmp_path / "calls").exists() else ""
    assert proc.returncode == 0, proc.stderr[-1500:] + calls
    assert "PATH-" not in calls, calls
    assert "FIXED-PYTHON" in calls and "FIXED image inspect amastan/sidecar:t" in calls, calls


def test_the_verify_library_keeps_path_on_a_build_host(tmp_path: Path) -> None:
    """Sourced without stack-up's programs (a build host), python3 and docker come from PATH."""
    for name, body in (("python3", 'echo "PATH-python3" >>"$CALLS"\nexec /usr/bin/python3 "$@"\n'),
                       ("docker", 'echo "PATH-docker $*" >>"$CALLS"\nexit 0\n')):
        _exe(tmp_path / "bin" / name, body)
    manifest = tmp_path / "m.json"
    manifest.write_text('{"images": [{"image": "amastan/sidecar:t"}]}\n', encoding="utf-8")
    calls = tmp_path / "calls"
    proc = _run(["bash", "-c", 'source "$1" && amastan_verify_docker_images_present "$2"', "bash", str(ROOT / VERIFY_LIB),
                 str(manifest)], _env(PATH=f"{tmp_path / 'bin'}:/usr/bin:/bin", CALLS=str(calls)))
    assert proc.returncode == 0, proc.stderr[-1500:]
    got = calls.read_text(encoding="utf-8")
    assert "PATH-python3" in got and "PATH-docker image inspect amastan/sidecar:t" in got, got


def test_stack_up_hands_the_verify_library_its_fixed_programs_before_it_sources_it() -> None:
    lines = _code(STACK_UP)
    sets = [i for i, line in enumerate(lines) if re.match(r"^VERIFY_PYTHON=\$STACK_PYTHON VERIFY_DOCKER=\$DOCKER$", line)]
    ro = [i for i, line in enumerate(lines) if re.match(r"^readonly VERIFY_PYTHON VERIFY_DOCKER$", line)]
    first_source = next(i for i, line in enumerate(lines) if re.match(r"^\s*(source|\.)\s", line))
    assert len(sets) == 1 and len(ro) == 1 and sets[0] < ro[0] < first_source, (sets, ro, first_source)


def test_the_verify_library_runs_no_python3_or_docker_by_name() -> None:
    lines = _code(ROOT / VERIFY_LIB)
    hits = [f"{i + 1}: {line.strip()}" for i, line in enumerate(lines) if _path_commands(line)]
    hits += [f"{i + 1}: {line.strip()}" for i, line in enumerate(lines) if re.search(r"""\[\s*["']docker["']""", line)]
    assert hits == [], "\n".join(hits)


# The disk and grow start files: every test-gated name is resolved at the top and readonly. The
# check runs the file up to that readonly line (nothing of the step itself runs).
DISK_GROW = {
    "packaging/image/files/amastan-data-disk-boot": (
        "_DISK_SELF_DIR", (), {"ROOT": ("AMASTAN_DATA_DISK_ROOT", ""),
                               "TEST_PASSPHRASE_FILE": ("AMASTAN_DISK_PASSPHRASE_FILE", "")}),
    "packaging/image/files/amastan-data-disk-enrol": (
        "_DISK_SELF_DIR", ("/dev/sdb",), {"ROOT": ("AMASTAN_DATA_DISK_ROOT", ""),
                                          "TEST_PASSPHRASE_FILE": ("AMASTAN_DISK_PASSPHRASE_FILE", ""),
                                          "TEST_RECOVERY_PENDING": ("AMASTAN_RECOVERY_PENDING", ""),
                                          "TEST_EXTRA_PCRS": ("AMASTAN_TPM_EXTRA_PCRS", "")}),
    "packaging/image/files/amastan-grow-later": (
        "_GROW_SELF_DIR", (), {"SYSFS": ("AMASTAN_SYSFS", "/sys"), "KEY_FILE": ("AMASTAN_GROW_KEY_FILE", ""),
                               "BOOTSTRAP_KEY": ("AMASTAN_BOOTSTRAP_KEY_STAGED", "/run/amastan/bootstrap.key"),
                               "GROW_LV": ("AMASTAN_GROW_LV", "vg0/docker")}),
    "packaging/image/files/amastan-grow-root": (
        "_GROW_SELF_DIR", (), {"SYSFS": ("AMASTAN_SYSFS", "/sys"),
                               "BOOTSTRAP_KEY": ("AMASTAN_BOOTSTRAP_KEY_STAGED", "/run/amastan/bootstrap.key"),
                               "GROW_LV": ("AMASTAN_GROW_LV", "vg0/docker")}),
}


def _resolved(tmp_path: Path, rel: str, *, marker: bool) -> tuple[dict[str, str], str]:
    self_dir, args, names = DISK_GROW[rel]
    text = (ROOT / rel).read_text(encoding="utf-8")
    m = re.search(rf"(?m)^readonly {self_dir} .*$", text)
    assert m, f"{rel}: no 'readonly {self_dir} ...' line after the gated values"
    for var in names:
        assert re.search(rf"\b{var}\b", m.group(0)), f"{rel}: {var} is not readonly"
    copy = _tree(tmp_path, rel)
    copy.write_text(text[: m.end()] + "\n" + "".join(f'printf "%s=%s\\n" {v} "${v}"\n' for v in names) + "exit 0\n",
                    encoding="utf-8")
    env = _env(**{name: f"{tmp_path}/test-{name}" for name, _ in names.values()})
    proc = _run(["bash", str(copy), *args], env, marker=marker)
    assert proc.returncode == 0, proc.stderr[-1500:]
    got = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    return got, proc.stderr


@pytest.mark.parametrize("rel", sorted(DISK_GROW), ids=lambda r: r.rsplit("/", 1)[1])
def test_the_disk_and_grow_steps_ignore_their_test_values_without_the_marker(tmp_path: Path, rel: str) -> None:
    _no_marker()
    got, err = _resolved(tmp_path, rel, marker=False)
    for var, (name, fixed) in DISK_GROW[rel][2].items():
        assert got.get(var) == fixed, (var, got)
        assert _ignored(err, name), (name, err[-1500:])


@pytest.mark.parametrize("rel", sorted(DISK_GROW), ids=lambda r: r.rsplit("/", 1)[1])
def test_the_disk_and_grow_steps_honour_their_test_values_with_the_marker(tmp_path: Path, rel: str) -> None:
    got, _ = _resolved(tmp_path, rel, marker=True)
    for var, (name, _) in DISK_GROW[rel][2].items():
        assert got.get(var) == f"{tmp_path}/test-{name}", (var, got)


RUNTIME_ENV_LIB = ROOT / "scripts/appliance/lib-runtime-env.sh"


def _runtime_env_paths(tmp_path: Path, *, marker: bool) -> tuple[list[str], str]:
    root = tmp_path / "root"
    (root / "config/dynamic").mkdir(parents=True)
    (root / "config/dynamic/runtime.env").write_text("", encoding="utf-8")  # the fallback: resolve stops there
    forced = tmp_path / "forced.env"
    proc = _run(["bash", "-c", 'ROOT=$2; source "$1"; amastan_public_env_files; amastan_resolve_runtime_env_path; '
                 'echo "RESOLVED=$AMASTAN_RUNTIME_ENV"', "bash", str(RUNTIME_ENV_LIB), str(root)],
                _env(AMASTAN_RUNTIME_ENV_FORCE=str(forced)), marker=marker)
    assert proc.returncode == 0, proc.stderr[-1500:]
    return proc.stdout.splitlines(), proc.stderr


def test_lib_runtime_env_ignores_a_forced_runtime_env_without_the_marker(tmp_path: Path) -> None:
    _no_marker()
    out, err = _runtime_env_paths(tmp_path, marker=False)
    assert str(tmp_path / "forced.env") not in "\n".join(out), out
    assert "/etc/amastan/runtime.env" in out, out
    assert out[-1] == f"RESOLVED={tmp_path / 'root/config/dynamic/runtime.env'}", out
    assert _ignored(err, "AMASTAN_RUNTIME_ENV_FORCE"), err[-1500:]


def test_lib_runtime_env_honours_a_forced_runtime_env_with_the_marker(tmp_path: Path) -> None:
    out, _ = _runtime_env_paths(tmp_path, marker=True)
    assert str(tmp_path / "forced.env") in out[:-1], out
    assert out[-1] == f"RESOLVED={tmp_path / 'forced.env'}", out


# ---------- Round 3 (RULING (CTO) W9-SEC1 R2) ----------

ADMIN_UI_APPLY = "scripts/appliance/apply-admin-ui-scheme.sh"


def _admin_ui_apply(tmp_path: Path, *args: str, **extra: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """apply-admin-ui-scheme.sh in a tree of its own, a recording docker as the stored compose argv and a
    test runtime.env (test-gated: the run is under the marker)."""
    tree = tmp_path / "tree"
    for rel in (ADMIN_UI_APPLY, "scripts/appliance/lib-runtime-env.sh", "scripts/productization/amastan-test-env.sh"):
        dst = tree / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, dst)
    calls = tmp_path / "calls"
    bin_ = tmp_path / "bin"
    _exe(bin_ / "docker", f'echo "$*" >>"{calls}"\n')
    rt = tmp_path / "runtime.env"
    rt.write_text(f"SWG_LAYOUT=ha\nSWG_COMPOSE_CMD='{bin_}/docker compose -p amastan -f docker-compose.yml'\n", encoding="utf-8")
    proc = _run(["bash", str(tree / ADMIN_UI_APPLY), "--scheme", "http", "--clear-hatch", *args],
                _env(PATH=f"{bin_}:/usr/bin:/bin", AMASTAN_RUNTIME_ENV_FORCE=str(rt), **extra), marker=True)
    return proc, (calls.read_text(encoding="utf-8").splitlines() if calls.exists() else [])


def test_the_admin_ui_apply_ignores_a_skip_compose_value_from_the_environment(tmp_path: Path) -> None:
    proc, calls = _admin_ui_apply(tmp_path, AMASTAN_ADMIN_UI_SKIP_COMPOSE="1")
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "compose skipped" not in proc.stdout, proc.stdout
    assert calls == ["compose -p amastan -f docker-compose.yml up -d --force-recreate admin-ui"], calls


def test_the_admin_ui_apply_skips_compose_only_when_asked_on_its_command_line(tmp_path: Path) -> None:
    proc, calls = _admin_ui_apply(tmp_path, "--skip-compose")
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "compose skipped" in proc.stdout and calls == [], (proc.stdout, calls)


def test_the_admin_ui_apply_reads_no_amastan_name_but_its_runtime_env_library() -> None:
    hits = [line.strip() for line in _code(ROOT / ADMIN_UI_APPLY) if re.search(r"\$\{?AMASTAN_", line)]
    assert hits == [], hits


def test_the_verify_library_loads_no_library_that_runs_docker_by_name() -> None:
    # amastan-stack-up sources the verify library, which calls nothing of lib-docker-image-bundle.sh
    # (the export path's helpers, docker by name): it no longer loads it on the start path.
    sources = [line.strip() for line in _code(ROOT / VERIFY_LIB) if re.match(r"\s*(source|\.)\s", line)]
    assert not any("lib-docker-image-bundle" in s for s in sources), sources
    bundle = (ROOT / "scripts/release/lib-docker-image-bundle.sh").read_text(encoding="utf-8")
    defined = re.findall(r"^(amastan_[a-z_]+)\(\)", bundle, re.M)
    assert defined, "lib-docker-image-bundle.sh defines no helpers: update this test"
    verify = "\n".join(_code(ROOT / VERIFY_LIB))
    assert [f for f in defined if re.search(rf"\b{f}\b", verify)] == []


# ---------- Round 4 (RULING (CTO) W9-SEC1 ROUND 3) ----------

SELFTEST_UNITS = {
    "packaging/image/files/amastan-selftest.service": "/opt/amastan",
    "config/systemd/amastan-selftest.service": "/home/swg/swg-project",
}


@pytest.mark.parametrize("rel", sorted(SELFTEST_UNITS))
def test_the_selftest_unit_names_its_root_on_the_command_line(rel: str) -> None:
    # The selftest's AMASTAN_ROOT is test-gated now: the unit passes the root with --root instead.
    lines = (ROOT / rel).read_text(encoding="utf-8").splitlines()
    assert not [line for line in lines if "AMASTAN_ROOT" in line], rel
    starts = [line for line in lines if line.startswith("ExecStart=")]
    assert len(starts) == 1 and re.search(rf"\sselftest\s.*--root {re.escape(SELFTEST_UNITS[rel])}(\s|$)", starts[0]), starts


def test_the_selftest_installer_points_the_root_at_its_project() -> None:
    text = (ROOT / "scripts/runtime/install-amastan-selftest-systemd.sh").read_text(encoding="utf-8")
    assert "AMASTAN_ROOT" not in text
    assert '-e "s|--root /home/swg/swg-project|--root ${PROJECT}|g"' in text


# ---------- Round 5 (RULING (CTO) W9-SEC1 ROUND 4) ----------
# first-boot-enrol.sh: AMASTAN_TPM_EXTRA_PCRS goes through the shared marker-only gate
# (amastan_test_gated_path), so an inherited value is named as ignored; the script's own rule stays:
# honoured only with --i-am-a-disposable-vm as well. The check runs the shipped script, from a copy
# of its tree, up to step_tpm_bind (no step runs), then prints tpm_pcr_ids.
ENROL = "scripts/productization/disk-encryption/first-boot-enrol.sh"
ENROL_TREE = (ENROL, "scripts/productization/lib-disposable-vm-guard.sh", "scripts/productization/amastan-test-env.sh",
              "appliance-cli/internal/diskencrypt/amastan-test-env-vars.list")


def _enrol_pcrs(tmp_path: Path, *, marker: bool, flag: bool, inherited: str | None) -> tuple[str, str]:
    tree = tmp_path / "tree"
    for rel in ENROL_TREE:
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tree / rel)
    text = (ROOT / ENROL).read_text(encoding="utf-8")
    cut = text.index("\nstep_tpm_bind() {\n")
    (tree / ENROL).write_text(text[:cut] + '\nprintf "PCRS=%s\\n" "$(tpm_pcr_ids)"\nexit 0\n', encoding="utf-8")
    stage = tmp_path / "stage"
    stage.mkdir()
    env = _env() if inherited is None else _env(AMASTAN_TPM_EXTRA_PCRS=inherited)
    argv = ["bash", str(tree / ENROL), "--root", str(stage)] + (["--i-am-a-disposable-vm"] if flag else [])
    proc = _run(argv, env, marker=marker)
    assert proc.returncode == 0, proc.stderr[-1500:]
    got = [line[5:] for line in proc.stdout.splitlines() if line.startswith("PCRS=")]
    assert len(got) == 1, proc.stdout[-1500:]
    return got[0], proc.stderr


@pytest.mark.parametrize("flag", [False, True], ids=["no-flag", "flag"])
def test_the_enrol_ignores_and_names_inherited_extra_pcrs_without_the_marker(tmp_path: Path, flag: bool) -> None:
    _no_marker()
    pcrs, err = _enrol_pcrs(tmp_path, marker=False, flag=flag, inherited="4,9")
    assert pcrs == "7", pcrs
    assert _ignored(err, "AMASTAN_TPM_EXTRA_PCRS"), err[-1500:]


def test_the_enrol_ignores_and_names_inherited_extra_pcrs_without_the_disposable_flag(tmp_path: Path) -> None:
    pcrs, err = _enrol_pcrs(tmp_path, marker=True, flag=False, inherited="4,9")
    assert pcrs == "7", pcrs
    assert _ignored(err, "AMASTAN_TPM_EXTRA_PCRS"), err[-1500:]


def test_the_enrol_honours_extra_pcrs_with_the_marker_and_the_disposable_flag(tmp_path: Path) -> None:
    pcrs, err = _enrol_pcrs(tmp_path, marker=True, flag=True, inherited="4,9")
    assert pcrs == "7,4,9", pcrs
    assert not _ignored(err, "AMASTAN_TPM_EXTRA_PCRS"), err[-1500:]


def test_the_enrol_names_nothing_when_no_extra_pcrs_are_inherited(tmp_path: Path) -> None:
    _no_marker()
    pcrs, err = _enrol_pcrs(tmp_path, marker=False, flag=False, inherited=None)
    assert pcrs == "7", pcrs
    assert "from the environment ignored" not in err, err[-1500:]


def test_the_enrol_reads_extra_pcrs_only_through_the_gate() -> None:
    code = list(enumerate(_code(ROOT / ENROL)))
    raw = [f"{i + 1}: {c.strip()}" for i, c in code if re.search(r"\$\{?!?AMASTAN_TPM_EXTRA_PCRS\b", c)]
    gated = [i for i, c in code if "amastan_test_gated_path AMASTAN_TPM_EXTRA_PCRS " in c]
    assert raw == [] and len(gated) == 1, ("\n".join(raw), gated)


# AMASTAN_ADMIN_TOKEN (CTO call, round 5): an input credential, not a test override. The automated
# backup reads it and never prints it: neither in the dry run nor when the sidecar cannot be reached.
# Guard (passes before and after R5); the Go readers have their own (adminui, backup).
BACKUP = ROOT / "scripts/appliance/run-automated-backup.sh"
ADMIN_TOKEN = "r5-admin-token-never-printed"


@pytest.mark.parametrize("dry", [True, False], ids=["dry-run", "unreachable"])
def test_the_backup_never_prints_the_admin_token(tmp_path: Path, dry: bool) -> None:
    stub = _exe(tmp_path / "bin/docker", "exit 1\n")
    project = tmp_path / "project"
    project.mkdir()
    env = _env(AMASTAN_ADMIN_TOKEN=ADMIN_TOKEN, SIDECAR_URL="http://127.0.0.1:1", SWG_PROJECT_DIR=str(project),
               BACKUP_OFFSITE_DIR=str(tmp_path / "offsite"), PATH=f"{stub.parent}:/usr/bin:/bin")
    proc = _run(["bash", str(BACKUP)] + (["--dry-run"] if dry else []), env)
    assert proc.returncode == (0 if dry else 1), proc.stdout[-1500:] + proc.stderr[-1500:]
    assert ADMIN_TOKEN not in proc.stdout + proc.stderr, proc.stdout[-1500:] + proc.stderr[-1500:]
    written = [p for p in tmp_path.rglob("*") if p.is_file() and ADMIN_TOKEN.encode() in p.read_bytes()]
    assert written == [], written


# Review A on f5ebd552 (P1): every root script that sources the gate helper reaches an updated box.
# The list is derived (a new gated script cannot be forgotten): each one, and the helper itself, is in
# UPDATE_CONFIG_PATHS and watched by the bundle guard, and the update restart installs it exactly
# where (and with the mode) 01-install-amastan-host.sh does, or makes it executable in place.
BUNDLE_BUILDER = ROOT / "scripts/release/build-update-bundle.sh"
IMAGE_INSTALL = ROOT / "packaging/image/scripts/01-install-amastan-host.sh"
HOST_UNITS = ROOT / "appliance-cli/cmd/amastan-priv/update_host_units.go"
GATE_HELPER = "scripts/productization/amastan-test-env.sh"


def _gated_root_scripts() -> list[str]:
    out = []
    for d in ("packaging/image/files", "packaging/host/firewall"):
        for p in sorted((ROOT / d).iterdir()):
            if p.is_file() and p.read_bytes().startswith(b"#!") and GATE_HELPER in "\n".join(_code(p)):
                out.append(f"{d}/{p.name}")
    assert len(out) >= 9, out
    return out


def _update_config_paths() -> list[str]:
    m = re.search(r"(?ms)^UPDATE_CONFIG_PATHS=\(\n(.*?)^\)", BUNDLE_BUILDER.read_text(encoding="utf-8"))
    assert m, "UPDATE_CONFIG_PATHS=( ... ) not found"
    return m.group(1).split()


def test_the_update_bundle_ships_every_gated_root_script_and_the_gate() -> None:
    listed = set(_update_config_paths())
    text = BUNDLE_BUILDER.read_text(encoding="utf-8")
    fn = re.search(r"(?ms)^update_config_path_watched\(\) \{\n.*?^\}\n", text)
    assert fn, "update_config_path_watched() not found"
    for rel in _gated_root_scripts() + [GATE_HELPER]:
        assert rel in listed, f"{rel} is not in UPDATE_CONFIG_PATHS"
        proc = subprocess.run(["bash", "-c", fn.group(0) + 'update_config_path_watched "$1"', "bash", rel], check=False)
        assert proc.returncode == 0, f"{rel} is not watched by update_config_path_watched"


def test_the_update_installs_every_gated_root_script_where_the_image_does() -> None:
    image: dict[str, set[tuple[str, int]]] = {}
    for line in IMAGE_INSTALL.read_text(encoding="utf-8").splitlines():
        m = re.fullmatch(r'install -m (0[0-7]{3}) "\$FILES_DIR/([^"]+)" (\S+)', line.strip())
        if m:
            dst = m.group(3) + (m.group(2) if m.group(3).endswith("/") else "")
            image.setdefault("packaging/image/files/" + m.group(2), set()).add((dst, int(m.group(1), 8)))
    go = HOST_UNITS.read_text(encoding="utf-8")
    update: dict[str, set[tuple[str, int]]] = {}
    for src, dst, mode in re.findall(r'\{"([^"]+)", "([^"]+)", 0o([0-7]{3})\}', go):
        update.setdefault(src, set()).add((dst, int(mode, 8)))
    m = re.search(r"(?s)for _, rel := range \[\]string\{(.*?)\} \{", go)
    assert m, "the in-place chmod list is not found in update_host_units.go"
    in_place = set(re.findall(r'"([^"]+)"', m.group(1)))
    for rel in _gated_root_scripts():
        if rel in image:
            assert update.get(rel) == image[rel], f"{rel}: update installs {update.get(rel)}, the image {image[rel]}"
        else:
            assert rel in in_place, f"{rel}: not installed by the image and not made executable in place"


def test_the_update_installs_the_selftest_unit_where_the_image_does() -> None:
    rel = "packaging/image/files/amastan-selftest.service"
    go = HOST_UNITS.read_text(encoding="utf-8")
    assert f'{{"{rel}", "/etc/systemd/system/amastan-selftest.service", 0o644}}' in go
    assert rel in _update_config_paths()


# The union after the rebase onto W9-4 (b01b7a87): amastan-priv's broker Test sources
# lib-stack-prepare.sh from the install root as root, as amastan-stack-up does. Every other file that
# names the gate helper is shipped by the update, or is build-time only, or is in the named list below.
GATED_BUILD_ONLY = ("packaging/image/scripts/", "scripts/release/")
# The disk-encryption tree: staged into /usr/lib/amastan/disk-encryption by the image build
# (02-stage-appliance-tag.sh) and not refreshed by an update (open, report Round 5). Only shrinks.
GATED_NOT_UPDATED = {
    "packaging/host/disk-encryption.files",
    "scripts/productization/lib-disposable-vm-guard.sh",
    "scripts/productization/lib-install-disk-encryption-tree.sh",
}


def _files_naming_the_gate() -> set[str]:
    out = set()
    for d in ("packaging", "scripts"):
        for p in (ROOT / d).rglob("*"):
            rel = str(p.relative_to(ROOT))
            if p.is_file() and "__pycache__" not in p.parts and rel != GATE_HELPER and b"amastan-test-env.sh" in p.read_bytes():
                out.add(rel)
    return out


def test_every_file_naming_the_gate_reaches_an_updated_box_or_is_named() -> None:
    gated = _files_naming_the_gate()
    listed = set(_update_config_paths())
    host = set(_gated_root_scripts())
    for rel in sorted(gated - host - GATED_NOT_UPDATED):
        if not rel.startswith(GATED_BUILD_ONLY):
            assert rel in listed, f"{rel} names the gate and runs from the install root, but the update does not ship it"
    for lib in ("scripts/appliance/stack-prepare/lib-stack-prepare.sh", "scripts/appliance/lib-runtime-env.sh"):
        assert lib in gated and lib in listed, lib
    assert GATED_NOT_UPDATED <= gated, GATED_NOT_UPDATED - gated


# ---------- Rebase onto 41dd132f: W9-6's apply-own-monitoring.sh ----------

OWN_MONITORING = ROOT / "scripts/appliance/apply-own-monitoring.sh"


def test_the_own_monitoring_switch_ignores_a_forced_runtime_env_without_the_marker(tmp_path: Path) -> None:
    """W9-6's switch resolves runtime.env through lib-runtime-env: without the marker a forced file is
    ignored and named, the fixed one is used (absent here), so it refuses; nothing runs or is saved."""
    _no_marker()
    calls = tmp_path / "calls"
    stub = _exe(tmp_path / "compose-stub", f'echo "$*" >>"{calls}"\n')
    forced = tmp_path / "runtime.env"
    forced.write_text(f"SWG_LAYOUT=ha\nSWG_COMPOSE_CMD='{stub} compose -p amastan'\n", encoding="utf-8")
    dotenv = tmp_path / ".env"
    dotenv.write_text("SWG_OWN_MONITORING=0\n", encoding="utf-8")
    dotenv.chmod(0o600)
    proc = _run(["bash", str(OWN_MONITORING), "on"], _env(AMASTAN_RUNTIME_ENV_FORCE=str(forced), REMOTE_DIR=str(tmp_path)))
    assert proc.returncode != 0, proc.stdout
    assert _ignored(proc.stderr, "AMASTAN_RUNTIME_ENV_FORCE"), proc.stderr[-1500:]
    assert not calls.exists(), calls.read_text(encoding="utf-8")
    assert dotenv.read_text(encoding="utf-8") == "SWG_OWN_MONITORING=0\n"
