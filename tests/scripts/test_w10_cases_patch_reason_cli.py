"""W10 A37: ``swg-admin configure cases patch --status false_positive`` needs a reason.

The case PATCH answers 422 ``reason_required`` for ``false_positive`` without a ``reason`` (A37). The CLI
sends ``--reason``, and refuses a false alarm without one before calling the appliance. No HTTP call is made
here: the CLI's JSON call is replaced by a recorder; no real token is read or minted.
"""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CASE_ID = "65a1b2c3d4e5f60718293a4b"


def _cli():
    spec = importlib.util.spec_from_file_location("swg_admin_cli_w10_cases_patch", REPO / "scripts/ops/swg-admin.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def cli(monkeypatch: pytest.MonkeyPatch):
    mod = _cli()
    calls: list[tuple[str, str, dict]] = []

    def record(method, path, body=None, **_kw):
        calls.append((method, path, dict(body or {})))
        return 0

    def refuse(*_a, **_kw):
        raise AssertionError("no token, mint or subprocess in this test")

    monkeypatch.setattr(mod, "_json_call_and_print", record)
    monkeypatch.setattr(mod, "_USE_TOKEN_CACHE", False, raising=False)
    monkeypatch.setattr(mod, "_resolve_bearer_token", refuse)
    monkeypatch.setattr(mod, "_admin_jwt", refuse)
    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)

    def run(*extra: str) -> int:
        argv = ["configure", "cases", "patch", "--case-id", CASE_ID, *extra, "--confirm"]
        return mod.main(argv)

    run.calls = calls
    return run


def test_false_alarm_sends_the_reason(cli) -> None:
    rc = cli("--status", "false_positive", "--reason", "Duplicate of a closed case")
    assert rc == 0
    assert cli.calls == [
        ("PATCH", f"/api/v1/cases/{CASE_ID}", {"status": "false_positive", "reason": "Duplicate of a closed case"})
    ]


def test_false_alarm_without_a_reason_is_refused_before_any_call(cli, capsys) -> None:
    rc = cli("--status", "false_positive")
    assert rc == 2
    assert cli.calls == []
    assert "--reason" in capsys.readouterr().err


def test_blank_reason_counts_as_none(cli) -> None:
    assert cli("--status", "false_positive", "--reason", "   ") == 2
    assert cli.calls == []


def test_other_status_needs_no_reason_and_sends_none(cli) -> None:
    assert cli("--status", "investigating") == 0
    assert cli.calls == [("PATCH", f"/api/v1/cases/{CASE_ID}", {"status": "investigating"})]
