"""W6F LABA-12 round 2: the audited licence-clock reset outside the API.

CTO ruling (2026-12-20): a box whose fast clock is corrected loses that time at the end of its
licence; a superadmin can give it back with an audited reset. The console button and
``swg-admin license clock-reset`` both call ``POST /admin/license/clock/reset``, which writes the
audit trail before it acts. The audit row records how much licence time was given back.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

from sidecar.tests.test_license_x5 import _clock_client

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"
REASON = "chrony corrected a clock that ran 20 min ahead"


def test_the_reset_audit_row_records_how_much_licence_time_it_gave_back(monkeypatch: pytest.MonkeyPatch) -> None:
    client, _kv, audited = _clock_client(monkeypatch, audit_ok=True)
    before = client.get("/admin/license/clock").json()
    r = client.post("/admin/license/clock/reset", json={"reason": REASON})
    assert r.status_code == 200, r.text
    details = audited[0]["details"]
    assert details["reason"] == REASON
    assert details["licence_clock"] == before["licence_clock"] == 4_000_000_000
    assert details["given_back_seconds"] == pytest.approx(before["behind_seconds"], abs=5)


# --- swg-admin license clock-reset -------------------------------------------------------------------


def _load_cli():
    spec = importlib.util.spec_from_file_location("swg_admin_cli_w6f_clock", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def cli(monkeypatch: pytest.MonkeyPatch):
    mod = _load_cli()
    calls: list[dict[str, Any]] = []
    roles: list[str | None] = []

    def _token(r: str | None = None) -> str:
        roles.append(r)
        return "test-token"  # never a real token

    def _http(method: str, path: str, *, body: Any = None, token: str = "", query: Any = None, timeout: float = 30.0):
        calls.append({"method": method, "path": path, "body": body})
        if method == "GET" and path == "/admin/license/clock":
            return 200, {
                "now": 1_797_792_442,
                "highwater": 1_797_793_642,
                "licence_clock": 1_797_793_642,
                "behind_seconds": 1200,
                "skew_seconds": 300,
                "rolled_back": True,
            }
        if method == "POST" and path == "/admin/license/clock/reset":
            return 200, {"status": "reset", "previous": 1_797_793_642, "new": 1_797_792_442}
        return 404, {"detail": "not found"}

    monkeypatch.setattr(mod, "_require_token", _token)
    monkeypatch.setattr(mod, "_http_json", _http)
    return mod, calls, roles


def test_cli_has_a_licence_clock_reset_command() -> None:
    mod = _load_cli()
    args = mod.build_parser().parse_args(["license", "clock-reset", "--reason", REASON, "--confirm"])
    assert args.command == "license" and args.license_cmd == "clock-reset"
    assert args.reason == REASON and args.confirm is True


def test_cli_reset_without_confirm_names_the_time_and_changes_nothing(cli, capsys) -> None:
    mod, calls, _roles = cli
    rc = mod.dispatch_argv(["license", "clock-reset", "--reason", REASON])
    out = capsys.readouterr()
    text = out.out + out.err
    assert rc == 2
    assert "20 min" in text and "--confirm" in text
    assert [c["method"] for c in calls] == ["GET"]  # read only: nothing was reset


def test_cli_reset_with_confirm_calls_the_audited_endpoint_as_superadmin(cli, capsys, monkeypatch) -> None:
    mod, calls, roles = cli
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.setenv("USER", "ops")
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    rc = mod.dispatch_argv(["license", "clock-reset", "--reason", REASON, "--confirm"])
    out = capsys.readouterr()
    assert rc == 0, out
    posts = [c for c in calls if c["method"] == "POST"]
    # Round 3: the CLI also says it is the CLI and which OS user ran it (kept in the audit row).
    assert posts == [
        {
            "method": "POST",
            "path": "/admin/license/clock/reset",
            "body": {"reason": REASON, "via": "cli", "os_user": "ops"},
        }
    ]
    assert roles and set(roles) == {"superadmin"}
    assert "20 min" in out.out + out.err


def test_cli_reset_refuses_a_short_reason_before_calling_anything(cli, capsys) -> None:
    """Guard: the sidecar needs 8+ characters for the audit trail; say so instead of a raw 422."""
    mod, calls, _roles = cli
    rc = mod.dispatch_argv(["license", "clock-reset", "--reason", "ntp", "--confirm"])
    assert rc == 2
    assert calls == []


# --- round 3 (security review P3, CTO 2026-12-20): every reset is visible; the CLI says who ran it ----


def _inbox(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.notifications import inbox
    from sidecar.tests.test_notifications_inbox import FakeColl

    fake = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: fake)
    return fake


def _reset_rows(fake) -> list[dict[str, Any]]:
    return [d for d in fake.docs.values() if d.get("name") == "licence.clock_reset"]


def test_every_reset_raises_a_bell_row_and_a_system_chat_notice(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    from datetime import UTC, datetime

    from sidecar.app.licensing.clock_guard import human_duration
    from sidecar.app.notifications import dispatch, inbox

    fake = _inbox(monkeypatch)
    client, _kv, audited = _clock_client(monkeypatch, audit_ok=True)
    before = client.get("/admin/license/clock").json()
    r = client.post("/admin/license/clock/reset", json={"reason": REASON, "via": "console"})
    assert r.status_code == 200, r.text
    rows = _reset_rows(fake)
    assert len(rows) == 1, fake.docs
    row = rows[0]
    assert row["state"] == "open" and row["category"] == "system"
    given_back = human_duration(audited[0]["details"]["given_back_seconds"])
    assert given_back == human_duration(before["behind_seconds"])
    summary = row["summary"]
    assert "root-admin" in summary  # who
    assert "console" in summary.lower()  # which path
    assert given_back in summary  # the licence time given back
    assert REASON in summary  # why

    items = asyncio.run(inbox.list_items(states=["open"]))["items"]
    posts, _state = dispatch.chat_plan(None, items, datetime.now(UTC))
    assert len(posts) == 1, posts
    body = posts[0]["body"]
    assert "root-admin" in body and "console" in body.lower() and given_back in body and REASON in body

    # No cap: a second reset is a second row (audit plus visibility is the control).
    r = client.post("/admin/license/clock/reset", json={"reason": "second reset, same correction", "via": "console"})
    assert r.status_code == 200, r.text
    assert len(_reset_rows(fake)) == 2


def test_a_cli_reset_names_the_os_user_and_ssh_client_in_the_audit_row_and_the_notice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _inbox(monkeypatch)
    client, _kv, audited = _clock_client(monkeypatch, audit_ok=True)
    body = {"reason": REASON, "via": "cli", "os_user": "alice", "ssh_client": "192.0.2.10"}
    r = client.post("/admin/license/clock/reset", json=body)
    assert r.status_code == 200, r.text
    row = audited[0]
    assert row["user_id"] == "root-admin"  # the token's principal (swg-admin-cli for a local CLI token)
    details = row["details"]
    assert details["via"] == "cli"
    assert details["os_user"] == "alice"
    assert details["ssh_client"] == "192.0.2.10"
    summary = _reset_rows(fake)[0]["summary"]
    assert "alice" in summary and "192.0.2.10" in summary and "swg-admin" in summary


@pytest.mark.parametrize(
    "body,via",
    [
        ({"via": "cli", "os_user": "alice; rm -rf /", "ssh_client": "not-an-address"}, "cli"),
        ({"via": "somewhere"}, "api"),
        ({}, "api"),
    ],
)
def test_the_reset_keeps_only_well_formed_origin_details(monkeypatch: pytest.MonkeyPatch, body, via) -> None:
    fake = _inbox(monkeypatch)
    client, _kv, audited = _clock_client(monkeypatch, audit_ok=True)
    r = client.post("/admin/license/clock/reset", json={"reason": REASON, **body})
    assert r.status_code == 200, r.text
    details = audited[0]["details"]
    assert details["via"] == via
    assert "os_user" not in details and "ssh_client" not in details
    summary = _reset_rows(fake)[0]["summary"]
    assert "rm -rf" not in summary and "not-an-address" not in summary
    if via == "api":
        assert "admin API" in summary


def test_cli_reset_sends_sudo_user_and_the_ssh_client_address(cli, capsys, monkeypatch) -> None:
    mod, calls, _roles = cli
    monkeypatch.setenv("SUDO_USER", "alice")
    monkeypatch.setenv("USER", "root")
    monkeypatch.setenv("SSH_CONNECTION", "192.0.2.10 52144 192.0.2.1 22")
    assert mod.dispatch_argv(["license", "clock-reset", "--reason", REASON, "--confirm"]) == 0
    posts = [c for c in calls if c["method"] == "POST"]
    assert posts[0]["body"] == {"reason": REASON, "via": "cli", "os_user": "alice", "ssh_client": "192.0.2.10"}


# --- ST-09 (P4): the fix text names the Licence page button or the command, not the raw POST ----------


def _probe_ctx(status, message: str = ""):
    from types import SimpleNamespace

    return SimpleNamespace(status=status, payload=SimpleNamespace(pack_type="business", max_users=50), message=message)


@pytest.mark.asyncio
async def test_st09_clock_behind_points_to_the_licence_page_or_the_command(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import AsyncMock

    from sidecar.app.licensing import clock_guard
    from sidecar.app.licensing import store as lic_store
    from sidecar.app.licensing.schema import LicenseStatus
    from sidecar.app.selftest import probe

    monkeypatch.setattr("sidecar.app.error_codes.logging.log_operator_error", lambda *a, **k: None)
    monkeypatch.setattr(lic_store, "resolve_license_context", AsyncMock(return_value=_probe_ctx(LicenseStatus.ACTIVE)))
    monkeypatch.setattr(
        clock_guard,
        "clock_state",
        AsyncMock(return_value={"rolled_back": True, "behind_seconds": 1200, "skew_seconds": 300}),
    )
    r = await probe.check_licence()
    assert r["status"] == "warn"
    assert "Reset licence clock" in r["fix"] and "swg-admin license clock-reset" in r["fix"]
    assert "POST" not in r["fix"] and "/admin/" not in r["fix"]


@pytest.mark.asyncio
async def test_st09_fails_when_the_licence_cannot_be_verified(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import AsyncMock

    from sidecar.app.licensing import clock_guard
    from sidecar.app.licensing import store as lic_store
    from sidecar.app.licensing.schema import LicenseStatus
    from sidecar.app.selftest import probe

    monkeypatch.setattr("sidecar.app.error_codes.logging.log_operator_error", lambda *a, **k: None)
    monkeypatch.setenv("SWG_PACK", "community")  # the edition rules must not call it "not valid"
    ctx = _probe_ctx(LicenseStatus("UNVERIFIED"), message="The licence cannot be verified right now")
    monkeypatch.setattr(lic_store, "resolve_license_context", AsyncMock(return_value=ctx))
    monkeypatch.setattr(clock_guard, "clock_state", AsyncMock(return_value={"rolled_back": False}))
    r = await probe.check_licence()
    assert r["status"] == "fail"
    assert r["ams_code"] == "AMS-6006"
    assert "cannot be verified right now" in r["detail"]
    assert "swg-admin license clock-reset" in r["fix"]
