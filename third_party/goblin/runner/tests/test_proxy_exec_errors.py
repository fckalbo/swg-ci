from __future__ import annotations

from unittest.mock import MagicMock

from control.proxy import ProxySyncResult
from runner.broker import DockerBroker
from runner.registry import SessionRegistry
from runner.tests.test_broker import CATALOG, FakeClient, STATE


def test_proxy_exec_surfaces_stderr_in_error_detail() -> None:
    broker = DockerBroker(
        FakeClient(),
        catalog_path=CATALOG,
        registry=SessionRegistry(),
        sessions_network="goblin-sessions",
        state_root=STATE,
        public_ip="203.0.113.10",
        appliance=False,
    )
    broker._caddy_exec = MagicMock(return_value=ProxySyncResult(ok=False, stderr="fmt: syntax error line 3"))
    out = broker.proxy_exec("fmt")
    assert out["ok"] is False
    assert out.get("error") == "proxy_failed"
    assert "syntax error" in out.get("detail", "")


def test_proxy_exec_detail_uses_last_error_line() -> None:
    broker = DockerBroker(
        FakeClient(),
        catalog_path=CATALOG,
        registry=SessionRegistry(),
        sessions_network="goblin-sessions",
        state_root=STATE,
        public_ip="203.0.113.10",
        appliance=False,
    )
    stderr = (
        '{"level":"info","msg":"using config from file"}\n'
        "Error: permission denied on routes\n"
    )
    broker._caddy_exec = MagicMock(return_value=ProxySyncResult(ok=False, stderr=stderr))
    out = broker.proxy_exec("validate")
    assert "permission denied" in out.get("detail", "")
    assert "using config from file" not in out.get("detail", "")