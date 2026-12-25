"""W9-SEC1 round 2 (RULING (CTO) W9-SEC1 R1): the host agent runs as root; no AMASTAN_* value from
its environment chooses a program it runs, a file it reads or how it runs the Admin UI apply. Nothing
in production sets them (swg-host-agent.service and host-agent.env carry only the socket, the netplan
timeout and the token): they are fixed. Tests patch the module, as test_grow_ops.py does."""

from __future__ import annotations

import importlib
import re
import subprocess
from pathlib import Path

import pytest

from swg_host_agent import admin_ui_ops, metrics_push_ops, node_facts

PKG = Path(__file__).resolve().parents[1] / "swg_host_agent"
TEST_VALUES = {
    "AMASTAN_ADMIN_UI_APPLY_CMD": "/nonexistent/test-admin-ui-apply",
    "AMASTAN_METRICS_PUSH_APPLY_CMD": "/nonexistent/test-metrics-push-apply",
    "AMASTAN_RUNTIME_ENV_FORCE": "/nonexistent/test-runtime.env",
    "AMASTAN_ROOT": "/nonexistent/test-root",
    "AMASTAN_RELEASE_ENV": "/nonexistent/test-release.env",
    "AMASTAN_ADMIN_UI_SKIP_COMPOSE": "1",
    "AMASTAN_ADMIN_UI_APPLY_TIMEOUT": "1",
}


@pytest.fixture
def test_env(monkeypatch: pytest.MonkeyPatch):
    for k, v in TEST_VALUES.items():
        monkeypatch.setenv(k, v)
    yield
    for k in TEST_VALUES:
        monkeypatch.delenv(k, raising=False)
    for mod in (admin_ui_ops, metrics_push_ops, node_facts):
        importlib.reload(mod)


def test_no_module_reads_an_amastan_name_from_the_environment() -> None:
    read = re.compile(r"""(?:getenv|environ(?:\.get)?)\s*[\(\[]\s*["'](AMASTAN_[A-Z0-9_]+)""")
    hits = [f"{p.name}:{i}: {line.strip()}" for p in sorted(PKG.glob("*.py"))
            for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if read.search(line)]
    assert hits == [], "\n".join(hits)


def test_the_apply_programs_are_fixed(test_env) -> None:
    assert importlib.reload(admin_ui_ops).DEFAULT_APPLY == "/home/swg/swg-project/scripts/appliance/apply-admin-ui-scheme.sh"
    assert importlib.reload(metrics_push_ops).APPLY_CMD == "/home/swg/swg-project/scripts/appliance/apply-metrics-push.sh"


def test_the_runtime_env_files_are_fixed(test_env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REMOTE_DIR", raising=False)
    mod = importlib.reload(admin_ui_ops)
    assert mod._runtime_env_files() == [
        Path("/etc/amastan/runtime.env"),
        Path("/home/swg/swg-project/config/dynamic/runtime.env"),
        Path("/home/swg/swg-project/.env"),
    ]


def test_the_release_env_is_fixed(test_env, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = importlib.reload(node_facts)
    seen: list[str] = []
    real = Path.read_text

    def spy(self: Path, *a, **k):
        seen.append(str(self))
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "read_text", spy)
    mod._product_version_from_release_env()
    assert seen == ["/etc/amastan/release.env"], seen


def test_the_admin_ui_apply_runs_the_fixed_program_with_its_fixed_options(test_env, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = importlib.reload(admin_ui_ops)
    calls: list[tuple[list[str], float]] = []

    def run(args, **kw):
        calls.append((list(args), kw.get("timeout")))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(mod.subprocess, "run", run)
    mod._run_apply("https", None)
    assert calls == [([mod.DEFAULT_APPLY, "--scheme", "https", "--clear-hatch"], 120.0)], calls


def test_the_runtime_env_files_ignore_a_remote_dir_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    # W9-SEC1 R3 (RULING (CTO) W9-SEC1 R2): REMOTE_DIR is a lab deploy-script name; nothing sets it for
    # the host agent, so it no longer chooses which runtime env the root agent reads.
    monkeypatch.setenv("REMOTE_DIR", "/nonexistent/test-remote-dir")
    try:
        assert importlib.reload(admin_ui_ops)._runtime_env_files() == [
            Path("/etc/amastan/runtime.env"),
            Path("/home/swg/swg-project/config/dynamic/runtime.env"),
            Path("/home/swg/swg-project/.env"),
        ]
    finally:
        monkeypatch.delenv("REMOTE_DIR", raising=False)
        importlib.reload(admin_ui_ops)
