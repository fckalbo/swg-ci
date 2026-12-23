"""Ruling W9-1 GATE-ROOT: check_mgmt_egress_subnet.py reads AMASTAN_DOCKER_DAEMON_JSON only under
the disposable-VM marker (the switch every test-gated name uses: amastan-test-env.sh
``amastan_test_env_overrides_active``, from the fixed install path, else the copy in this tree).

The Go scan (envlist_test.go) covers the shell start paths; this is its equivalent for the .py:
- static: the name is on amastan-test-env-vars.list, and every code line that names it is a
  ``_test_gated_path`` call; the live pools read goes through it;
- without the marker: a value from the environment is ignored (named), the fixed path is used;
- with the marker (with_disposable_marker.sh): it is honoured.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts/integrations/check_mgmt_egress_subnet.py"
LIST = ROOT / "appliance-cli/internal/diskencrypt/amastan-test-env-vars.list"
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"
TEST_ENV_HELPER = ROOT / "scripts/productization/amastan-test-env.sh"
NAME = "AMASTAN_DOCKER_DAEMON_JSON"
FIXED = "/etc/docker/daemon.json"

PROBE = (
    "import importlib.util, sys\n"
    "spec = importlib.util.spec_from_file_location('chk', sys.argv[1])\n"
    "mod = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(mod)\n"
    "print(mod._test_gated_path(sys.argv[2], sys.argv[3]))\n"
)


def _probe(value: str, *, marker: bool) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AMASTAN_")}
    env[NAME] = value
    argv = [sys.executable, "-I", "-c", PROBE, str(CHECKER), NAME, FIXED]
    if marker:
        argv = [str(WITH_MARKER), *argv]
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60)


def test_the_name_is_listed_and_read_only_through_the_gate() -> None:
    listed = {line.split("#", 1)[0].strip() for line in LIST.read_text(encoding="utf-8").splitlines()}
    assert NAME in listed, f"{NAME} is not on {LIST.name}"
    whole = re.compile(rf"(^|[^A-Z0-9_]){NAME}([^A-Z0-9_]|$)")
    seen = []
    for i, line in enumerate(CHECKER.read_text(encoding="utf-8").splitlines(), 1):
        code = line.strip()
        if code.startswith("#") or not whole.search(code):
            continue
        seen.append(i)
        assert re.search(rf'_test_gated_path\(\s*"{NAME}"', code), f"{CHECKER.name}:{i} reads {NAME} outside the gate: {code}"
    assert seen, f"{CHECKER.name} no longer reads {NAME}: update this test with the code"
    text = CHECKER.read_text(encoding="utf-8")
    assert re.search(rf'live_docker_pools\(_test_gated_path\("{NAME}", "{re.escape(FIXED)}"\)\)', text), (
        "the live Docker pools are not read through the gate"
    )


def test_without_the_marker_the_daemon_json_from_the_environment_is_ignored(tmp_path: Path) -> None:
    if subprocess.run(["bash", "-c", 'source "$1" && amastan_prod_disposable_marker_valid', "bash", str(TEST_ENV_HELPER)]).returncode == 0:
        pytest.fail("this host has a valid disposable-VM marker: the without-marker case cannot verify here")
    proc = _probe(str(tmp_path / "daemon.json"), marker=False)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == FIXED, proc.stdout
    assert f"{NAME} from the environment ignored" in proc.stderr, proc.stderr


def test_with_the_marker_the_daemon_json_from_the_environment_is_honoured(tmp_path: Path) -> None:
    proc = _probe(str(tmp_path / "daemon.json"), marker=True)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == str(tmp_path / "daemon.json"), proc.stdout
    assert "ignored" not in proc.stderr, proc.stderr
