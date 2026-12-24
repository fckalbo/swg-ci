"""W9-6: ``swg-admin monitoring own on|off|status`` (docs/design/w9-6-use-my-monitoring.md §5.1, §10).

The CLI is a client of ``GET|PUT /admin/monitoring/own`` (the sidecar audits, the agent applies). It
sends ``{"on": bool}`` and nothing else, never names a service, never runs docker, and prints the
state in plain words. On an edition that does not run the set it says so (founder D9).
"""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
ROUTE = "/admin/monitoring/own"
SET = ["cadvisor", "grafana_ha", "loki", "loki-init", "otel-collector", "promtail", "tempo"]
NOTE_HA = "Prometheus and alerts stay on."
NOTE_COMMUNITY = (
    "Nothing to switch off on this edition: Grafana, Loki, Promtail, Tempo, otel-collector and cAdvisor "
    "do not run here. Prometheus and alerts stay on."
)


def _cli():
    spec = importlib.util.spec_from_file_location("swg_admin_cli_w9_6", REPO / "scripts/ops/swg-admin.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _state(on: bool, *, community: bool = False, **extra: Any) -> dict[str, Any]:
    body = {
        "on": on,
        "source": "switch" if on else "default",
        "updated_by": "root" if on else None,
        "updated_at": "2026-12-23T10:00:00+00:00" if on else None,
        "stops": [] if community else SET,
        "keeps": ["prometheus", "alertmanager", "health"],
        "edition_runs_set": not community,
        "nothing_to_stop": community,
        "note": NOTE_COMMUNITY if community else NOTE_HA,
    }
    body.update(extra)
    return body


@pytest.fixture
def cli(monkeypatch: pytest.MonkeyPatch):
    mod = _cli()
    calls: list[tuple] = []
    answers: list[tuple[int, Any]] = []

    def fake_http_json(method, path, body=None, token="", *, query=None, timeout=30.0):
        calls.append((method, path, body, token))
        return answers.pop(0)

    def fake_token(roles=None):
        calls.append(("token", roles))
        return "fixture-token-not-a-credential"

    def no_subprocess(*_a, **_k):
        raise AssertionError("swg-admin monitoring must not run a local command")

    monkeypatch.setattr(mod, "_http_json", fake_http_json)
    monkeypatch.setattr(mod, "_require_token", fake_token)
    monkeypatch.setattr(subprocess, "run", no_subprocess)
    monkeypatch.setattr(subprocess, "call", no_subprocess)
    monkeypatch.setattr(subprocess, "Popen", no_subprocess)
    return mod, calls, answers


def _requests(calls) -> list[tuple]:
    return [(c[0], c[1], c[2]) for c in calls if c[0] != "token"]


def test_status_prints_the_state_plainly(cli, capsys) -> None:
    mod, calls, answers = cli
    answers.append((200, _state(False)))
    assert mod.main(["monitoring", "own", "status"]) == 0
    out = capsys.readouterr().out
    assert "Use my monitoring: off" in out
    assert "When on, it stops: " + ", ".join(SET) in out
    assert NOTE_HA in out
    assert _requests(calls) == [("GET", ROUTE, None)]
    assert ("token", "superadmin") in calls


def test_on_and_off_send_only_the_switch(cli, capsys) -> None:
    mod, calls, answers = cli
    answers.append((200, {**_state(True), "stopped": SET, "started": []}))
    assert mod.main(["monitoring", "own", "on"]) == 0
    out = capsys.readouterr().out
    assert "Use my monitoring: on" in out
    assert "Stopped: " + ", ".join(SET) in out
    assert "changed by root at 2026-12-23T10:00:00+00:00" in out
    assert NOTE_HA in out

    answers.append((200, {**_state(False), "stopped": [], "started": SET}))
    assert mod.main(["monitoring", "own", "off"]) == 0
    out = capsys.readouterr().out
    assert "Use my monitoring: off" in out and "Started: " + ", ".join(SET) in out

    assert _requests(calls) == [("PUT", ROUTE, {"on": True}), ("PUT", ROUTE, {"on": False})]
    for _m, _p, body in _requests(calls):
        assert set(body) == {"on"}
    assert not any("prometheus" in str(c).lower() or "alertmanager" in str(c).lower() for c in _requests(calls))


def test_community_says_nothing_to_switch_off(cli, capsys) -> None:
    """D9: same behaviour on every layout; where nothing runs, say so instead of pretending."""
    mod, calls, answers = cli
    answers.append((200, {**_state(True, community=True), "stopped": [], "started": []}))
    assert mod.main(["monitoring", "own", "on"]) == 0
    out = capsys.readouterr().out
    assert "Use my monitoring: on" in out
    assert "nothing to switch off on this edition" in out.lower()
    assert "Stopped:" not in out
    answers.append((200, _state(True, community=True)))
    assert mod.main(["monitoring", "own", "status"]) == 0
    assert "nothing to switch off on this edition" in capsys.readouterr().out.lower()


@pytest.mark.parametrize(
    ("code", "detail"),
    [
        (503, "The admin trail is unavailable; this change was not made."),
        (503, "The appliance agent could not apply this switch; nothing changed."),
        (403, "Forbidden"),
    ],
)
def test_a_refusal_claims_nothing(cli, capsys, code: int, detail: str) -> None:
    mod, _calls, answers = cli
    answers.append((code, {"detail": detail}))
    assert mod.main(["monitoring", "own", "on"]) == 1
    captured = capsys.readouterr()
    assert detail in captured.err
    assert "Use my monitoring: on" not in captured.out + captured.err


def test_no_option_names_a_service(cli) -> None:
    mod, calls, _answers = cli
    parser = mod.build_parser()
    for argv in (
        ["monitoring", "own", "on", "--service", "prometheus_ha"],
        ["monitoring", "own", "stop", "prometheus_ha"],
        ["monitoring", "own"],
    ):
        with pytest.raises(SystemExit):
            parser.parse_args(argv)
    assert _requests(calls) == []
