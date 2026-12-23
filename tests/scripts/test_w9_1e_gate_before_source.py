"""Ruling W9-1 GATE-BEFORE-SOURCE: no file a start sources can move a test-env gate.

The reviewer's case (w9-1-code-rereview2-a, P2): amastan-stack-up sourced the runtime
(AMASTAN_STACK_RUNTIME, then ungated) before it resolved AMASTAN_STACK_PREPARE_LIB, so a runtime
that redefined stack_test_env_overrides_active to ``return 0`` had the test library honoured
without the disposable-VM marker; a library sourced later could redefine prep_test_gated_path.

1. Every gated path of amastan-stack-up is resolved before anything from the environment is
   sourced or run; the library resolves its own when it is sourced, before any of its steps run.
2. The gate functions are readonly right after their definition (and the helper's switch), so a
   redefinition fails closed under ``set -e``; the helper still sources in a subshell.
3. The start's runtime, verify library, docker, zstd and SSO library are test-gated themselves
   (amastan-test-env-vars.list; the Go scan of appliance-cli/internal/diskencrypt).
4. Ruling W9-1 GATE-EXEC: so are the programs the library runs before the gate, the helpers'
   directory, their interpreter and amastan-priv (AMASTAN_STACK_PREPARE_DIR, AMASTAN_STACK_PYTHON,
   AMASTAN_PRIV_BIN): resolved when the library is sourced, readonly.
The stack-up behaviour cases are in test_w9_1e_live_overlay_argv.py.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
STACK_UP = ROOT / "packaging/image/files/amastan-stack-up"
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
HELPER = ROOT / "scripts/productization/amastan-test-env.sh"
SSO_LIB = ROOT / "scripts/appliance/lib-sso-enabled.sh"
LIST = ROOT / "appliance-cli/internal/diskencrypt/amastan-test-env-vars.list"
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"
FIXED_FW = Path("/opt/amastan/packaging/host/firewall/amastan-host-firewall.sh")

STACK_GATES = ("stack_test_env_overrides_active", "stack_test_gated_path")
PREP_GATES = ("prep_test_gated_path", "_prep_test_env_overrides_active")
HELPER_GATES = ("amastan__marker_file_valid", "amastan_prod_disposable_marker_valid", "amastan_test_env_overrides_active")
NEW_NAMES = ("AMASTAN_STACK_RUNTIME", "AMASTAN_STACK_LIB_VERIFY", "AMASTAN_STACK_DOCKER", "AMASTAN_STACK_ZSTD", "AMASTAN_SSO_LIB",
             "AMASTAN_STACK_PREPARE_DIR", "AMASTAN_STACK_PYTHON", "AMASTAN_PRIV_BIN")
FIXED_PRIV = Path("/usr/local/sbin/amastan-priv")


def _code(path: Path) -> list[str]:
    """Lines with comments blanked, so indexes stay true and a comment never matches."""
    return ["" if line.lstrip().startswith("#") else line for line in path.read_text(encoding="utf-8").splitlines()]


def _first(lines: list[str], rx: str) -> int:
    hits = [i for i, line in enumerate(lines) if re.search(rx, line)]
    assert hits, f"nothing matches {rx}"
    return hits[0]


def _readonly_f_line(lines: list[str], names: tuple[str, ...]) -> int:
    """The one ``readonly -f`` line that names every function of ``names``."""
    hits = [i for i, line in enumerate(lines) if re.match(r"\s*readonly -f\b", line) and all(re.search(rf"\b{n}\b", line) for n in names)]
    assert len(hits) == 1, f"one readonly -f line naming {names}: {hits}"
    return hits[0]


# ---------- static: the order ----------


def test_stack_up_resolves_every_gated_path_before_it_sources_or_runs_anything() -> None:
    lines = _code(STACK_UP)
    ro = _readonly_f_line(lines, STACK_GATES)
    for n in STACK_GATES:
        assert _first(lines, rf"^{n}\(\) \{{") < ro, f"{n} is made readonly right after its definition"
    first_source = _first(lines, r"^\s*(source|\.)\s")
    first_run = _first(lines, r"^load_preloaded_images$")
    calls = [i for i, line in enumerate(lines) if re.search(r"\bstack_test_gated_path [A-Z_]+ ", line)]
    assert calls, "no gated call in amastan-stack-up"
    assert ro < min(calls), "the gate functions are readonly before their first use"
    assert max(calls) < first_source < first_run, "every gated path is resolved before the first source"
    assert not any(re.search(r"\bprep_test_gated_path\b", line) for line in lines), \
        "amastan-stack-up resolves its paths itself, never through a function a sourced file defined"
    ro_vars = [i for i, line in enumerate(lines) if re.match(r"\s*readonly [^-]", line)]
    assert ro_vars and max(ro_vars) < first_source, "the resolved paths are readonly before the first source"
    named = " ".join(lines[i] for i in ro_vars)
    for v in ("_STACK_FIXED_ROOT", "_STACK_SELF_DIR", "ROOT", "RUNTIME", "LIB_VERIFY", "DOCKER", "ZSTD",
              "PREPARE_LIB", "LIB_SSO", "_egress_dir", "_egress_fw"):
        assert re.search(rf"(?<![A-Za-z0-9_]){v}(?![A-Za-z0-9_])", named), f"{v} is not readonly before the first source"


def test_the_library_makes_its_gates_readonly_and_resolves_its_paths_when_sourced() -> None:
    lines = _code(LIB)
    ro = _readonly_f_line(lines, PREP_GATES)
    for n in PREP_GATES:
        assert _first(lines, rf"^{n}\(\) \{{") < ro
    # Resolved at the top level, at source time (no indentation: not inside a function).
    for var, name in (("PREP_LAB_MARKER", "AMASTAN_LAB_MARKER"), ("PREP_HOST_FIREWALL", "AMASTAN_HOST_FIREWALL_SCRIPT"),
                      ("PREP_EGRESS_DIR", "AMASTAN_MGMT_EGRESS_DIR"), ("PREP_SSO_LIB", "AMASTAN_SSO_LIB"),
                      ("STACK_PREP_DIR", "AMASTAN_STACK_PREPARE_DIR"), ("STACK_PREP_PYTHON", "AMASTAN_STACK_PYTHON"),
                      ("PREP_PRIV_BIN", "AMASTAN_PRIV_BIN")):
        at = _first(lines, rf"^{var}=\$\(prep_test_gated_path {name} ")
        assert ro < at, f"{var} is resolved after the gates are readonly"
        assert any(re.match(rf"^readonly\b.*\b{var}\b", line) for line in lines[at:]), f"{var} is not readonly"
    for fn in ("prep_require_host_firewall", "prep_goblin_gateway_reserve", "prep_ensure_upgrade_defaults",
               "prep_merge_missing_secrets", "prep_need_python", "prep_appeal_base_url"):
        start = _first(lines, rf"^{fn}\(\) \{{")
        end = start + next(i for i, line in enumerate(lines[start:]) if line == "}")
        body = "\n".join(lines[start:end])
        assert "_test_gated_path" not in body and "AMASTAN_" not in body.replace("AMASTAN_MGMT_EGRESS", ""), \
            f"{fn} reads a gated path at call time"


def test_the_helper_makes_its_switch_readonly() -> None:
    lines = _code(HELPER)
    ro = _readonly_f_line(lines, HELPER_GATES)
    for n in HELPER_GATES:
        assert _first(lines, rf"^{n}\(\) \{{") < ro


def test_the_new_names_are_test_gated() -> None:
    listed = {line.split("#", 1)[0].strip() for line in LIST.read_text(encoding="utf-8").splitlines()}
    for n in NEW_NAMES:
        assert n in listed, f"{n} is not on amastan-test-env-vars.list"


# ---------- behaviour: the helper ----------


def test_the_helper_still_sources_in_a_subshell_and_a_redefinition_fails_closed() -> None:
    ok = subprocess.run(
        ["bash", "-c", 'set -euo pipefail; for i in 1 2; do (source "$1" && declare -F amastan_test_env_overrides_active >/dev/null) || exit 7; done; '
         '(source "$1"; amastan_test_env_overrides_active) && echo on || echo off', "bash", str(HELPER)],
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert ok.returncode == 0, ok.stderr
    assert ok.stdout.strip() in {"on", "off"}, ok.stdout
    bad = subprocess.run(
        ["bash", "-c", 'set -euo pipefail; source "$1"; amastan_test_env_overrides_active() { return 0; }; echo poisoned', "bash", str(HELPER)],
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert bad.returncode != 0 and "poisoned" not in bad.stdout
    assert "amastan_test_env_overrides_active: readonly function" in bad.stderr, bad.stderr


# ---------- behaviour: the library ----------


def _no_marker() -> None:
    probe = subprocess.run(["bash", "-c", 'source "$1" && amastan_prod_disposable_marker_valid', "bash", str(HELPER)])
    if probe.returncode == 0:
        pytest.fail("this host has a valid disposable-VM marker: the without-marker case cannot verify here")
    if FIXED_FW.exists():
        pytest.fail(f"{FIXED_FW} exists on this host: the fixed path would run a real firewall check")


def _tree(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """A stack root with the shipped SSO reader and a .env, a test firewall that passes, a test
    egress directory, and a fake systemctl that says both units are enabled."""
    root = tmp_path / "stack-root"
    (root / "scripts/appliance").mkdir(parents=True)
    (root / "scripts/appliance/lib-sso-enabled.sh").write_text(SSO_LIB.read_text(encoding="utf-8"), encoding="utf-8")
    (root / ".env").write_text("SWG_SSO_ENABLED=1\n", encoding="utf-8")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "systemctl").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    fw = tmp_path / "fw.sh"
    fw.write_text(f'#!/usr/bin/env bash\n: >"{tmp_path}/fw-ran"\nexit 0\n', encoding="utf-8")
    for f in (bin_ / "systemctl", fw):
        f.chmod(0o755)
    (tmp_path / "egress").mkdir()
    return root, {
        "PATH": f"{bin_}:{os.environ.get('PATH', '')}",
        "AMASTAN_HOST_FIREWALL_SCRIPT": str(fw),
        "AMASTAN_MGMT_EGRESS_DIR": str(tmp_path / "egress"),
        "AMASTAN_LAB_MARKER": str(tmp_path / "no-lab-marker"),
    }


def _lib(root: Path, env: dict[str, str], body: str, *, marker: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ([str(WITH_MARKER)] if marker else []) + ["bash", "-c", 'set -euo pipefail; ROOT=$1; LIB=$2; log() { echo "log: $*" >&2; }; '
         'die() { echo "die: $*" >&2; exit 1; }; source "$LIB"; ' + body, "bash", str(root), str(LIB)],
        env={**{k: v for k, v in os.environ.items() if k != "AMASTAN_MGMT_EGRESS"}, **env},
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip


@pytest.mark.parametrize("fn,poison", [
    ("prep_test_gated_path", 'prep_test_gated_path() { printf "%s" "${!1:-$2}"; }'),
    ("_prep_test_env_overrides_active", "_prep_test_env_overrides_active() { return 0; }"),
])
def test_a_library_that_redefines_the_gate_fails_closed(tmp_path: Path, fn: str, poison: str) -> None:
    """Sourced after the prepare library (as the SSO library is), a file that redefines its gate
    stops the shell; the deploy's host-firewall check never sees the test firewall."""
    _no_marker()
    root, env = _tree(tmp_path)
    proc = _lib(root, env, f'{poison}; prep_require_host_firewall; echo "AMASTAN_MGMT_EGRESS=${{AMASTAN_MGMT_EGRESS:-unset}}"')
    assert proc.returncode != 0, "a redefined gate must stop the shell"
    assert f"{fn}: readonly function" in proc.stderr, proc.stderr[-1500:]
    assert "AMASTAN_MGMT_EGRESS=on" not in proc.stdout
    assert not (tmp_path / "fw-ran").exists(), "the test firewall ran without the marker"


def test_the_library_ignores_a_test_sso_library_without_the_marker(tmp_path: Path) -> None:
    _no_marker()
    root, env = _tree(tmp_path)
    poison = tmp_path / "poison-sso.sh"
    poison.write_text(f': >"{tmp_path}/poison-sso-sourced"\n' + SSO_LIB.read_text(encoding="utf-8"), encoding="utf-8")
    proc = _lib(root, {**env, "AMASTAN_SSO_LIB": str(poison)}, "prep_ensure_upgrade_defaults; echo done")
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "AMASTAN_SSO_LIB from the environment ignored" in proc.stderr, proc.stderr[-1500:]
    assert not (tmp_path / "poison-sso-sourced").exists(), "the test SSO library was sourced without the marker"


def test_the_library_honours_a_test_sso_library_with_the_marker(tmp_path: Path) -> None:
    root, env = _tree(tmp_path)
    benign = tmp_path / "benign-sso.sh"
    benign.write_text(f': >"{tmp_path}/benign-sso-sourced"\n' + SSO_LIB.read_text(encoding="utf-8"), encoding="utf-8")
    proc = _lib(root, {**env, "AMASTAN_SSO_LIB": str(benign)}, "prep_ensure_upgrade_defaults; echo done", marker=True)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert "AMASTAN_SSO_LIB from the environment ignored" not in proc.stderr
    assert (tmp_path / "benign-sso-sourced").exists(), "under the marker the test SSO library is sourced"


def test_the_library_resolves_the_firewall_paths_when_sourced(tmp_path: Path) -> None:
    """A value set after the library was sourced (by a file sourced later) changes nothing."""
    _no_marker()
    root, env = _tree(tmp_path)
    late = {k: env.pop(k) for k in ("AMASTAN_HOST_FIREWALL_SCRIPT", "AMASTAN_MGMT_EGRESS_DIR")}
    exports = "; ".join(f"export {k}={v}" for k, v in late.items())
    proc = _lib(root, env, f'{exports}; prep_require_host_firewall; echo "AMASTAN_MGMT_EGRESS=${{AMASTAN_MGMT_EGRESS:-unset}}"', marker=True)
    assert proc.returncode != 0, "the paths resolved at source time are the fixed ones"
    assert "host_firewall_missing:script" in proc.stderr, proc.stderr[-1500:]
    assert not (tmp_path / "fw-ran").exists()


# ---------- behaviour: ruling GATE-EXEC (the programs the library runs) ----------


def _exec_tree(tmp_path: Path) -> tuple[Path, dict[str, str], Path]:
    """_tree with the shipped helpers at the fixed place ($ROOT/scripts/appliance/stack-prepare),
    a test interpreter and a test helpers' directory that leave a sentinel and then do the real
    work, and a test amastan-priv that leaves one too."""
    root, env = _tree(tmp_path)
    (root / "scripts/appliance/stack-prepare").symlink_to(LIB.parent)
    (root / ".env").write_text("SWG_SSO_ENABLED=1\n", encoding="utf-8")
    real_py = subprocess.run(["bash", "-c", "command -v python3"], capture_output=True, text=True).stdout.strip()
    assert real_py, "python3 not on PATH"
    py = tmp_path / "test-python"
    py.write_text(f'#!/usr/bin/env bash\n: >"{tmp_path}/py-ran"\nexec {real_py} "$@"\n', encoding="utf-8")
    helpers = tmp_path / "test-helpers"
    helpers.mkdir()
    real_helper = str(LIB.parent / "appeal-base.py")
    (helpers / "appeal-base.py").write_text(
        f"import runpy, sys\nopen({str(tmp_path / 'dir-ran')!r}, 'w').close()\n"
        f"sys.argv[0] = {real_helper!r}\nrunpy.run_path({real_helper!r}, run_name='__main__')\n",
        encoding="utf-8",
    )
    priv = tmp_path / "test-priv"
    priv.write_text(f'#!/usr/bin/env bash\n: >"{tmp_path}/priv-ran"\nexit 0\n', encoding="utf-8")
    for f in (py, priv):
        f.chmod(0o755)
    return root, {**env, "AMASTAN_STACK_PYTHON": str(py), "AMASTAN_STACK_PREPARE_DIR": str(helpers),
                  "AMASTAN_PRIV_BIN": str(priv), "SWG_DATA_IP": "192.0.2.10"}, tmp_path


EXEC_BODY = 'prep_appeal_base_url; prep_merge_missing_secrets; echo "base=${APPEAL_BASE_URL-<unset>}"'
EXEC_NAMES = ("AMASTAN_STACK_PYTHON", "AMASTAN_STACK_PREPARE_DIR", "AMASTAN_PRIV_BIN")
SENTINELS = ("py-ran", "dir-ran", "priv-ran")


def test_the_library_ignores_a_test_interpreter_helpers_and_priv_without_the_marker(tmp_path: Path) -> None:
    """The fixed ones run: python3, the helpers under the stack root, and no amastan-priv (absent
    here, so the merge step says it skips)."""
    _no_marker()
    if FIXED_PRIV.exists():
        pytest.fail(f"{FIXED_PRIV} exists on this host: the fixed path would run the real amastan-priv")
    root, env, sent = _exec_tree(tmp_path)
    proc = _lib(root, env, EXEC_BODY)
    assert proc.returncode == 0, proc.stderr[-1500:]
    for n in EXEC_NAMES:
        assert f"{n} from the environment ignored" in proc.stderr, (n, proc.stderr[-1500:])
    for s in SENTINELS:
        assert not (sent / s).exists(), f"{s}: a test program ran without the marker"
    assert "base=http://192.0.2.10" in proc.stdout, proc.stdout
    assert "amastan-priv not installed" in proc.stderr, proc.stderr[-1500:]


def test_the_library_honours_a_test_interpreter_helpers_and_priv_with_the_marker(tmp_path: Path) -> None:
    root, env, sent = _exec_tree(tmp_path)
    proc = _lib(root, env, EXEC_BODY, marker=True)
    assert proc.returncode == 0, proc.stderr[-1500:]
    for n in EXEC_NAMES:
        assert f"{n} from the environment ignored" not in proc.stderr
    for s in SENTINELS:
        assert (sent / s).exists(), f"{s}: under the marker the test program runs"
    assert "base=http://192.0.2.10" in proc.stdout, proc.stdout


@pytest.mark.parametrize("var", ["STACK_PREP_PYTHON", "STACK_PREP_DIR", "PREP_PRIV_BIN"])
def test_a_file_sourced_later_cannot_move_a_resolved_program(tmp_path: Path, var: str) -> None:
    _no_marker()
    root, env, sent = _exec_tree(tmp_path)
    proc = _lib(root, env, f'{var}={tmp_path}/elsewhere; echo moved')
    assert proc.returncode != 0 and "moved" not in proc.stdout
    assert f"{var}: readonly variable" in proc.stderr, proc.stderr[-1500:]
