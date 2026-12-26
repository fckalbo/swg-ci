"""W7-LINUX parity row 7: a Linux PC that goes silent raises the same unreachable alert as Windows.

``reachability.is_windows_os`` used to gate both the alert sync and the heartbeat refresh, so a
silent Linux PC never raised ``endpoint.unreachable``. macOS and an unknown OS still do not: no
agent ships for them. The browser fleet (Windows MSI deploy) stays Windows-only.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config
from sidecar.app.browser_catalog import reachability
from sidecar.app.main import app
from sidecar.app.pilot import routes as pilot_routes

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
WINDOW = 900


def _pc(host: str, os_name: Any, *, age_s: int, status: str = "active") -> dict[str, Any]:
    return {
        "device_id": f"dev-{host}",
        "hostname": host,
        "os": os_name,
        "status": status,
        "last_heartbeat": NOW - timedelta(seconds=age_s),
    }


STALE = WINDOW + 60
FRESH = 60


def _hosts(rows: list[dict[str, Any]]) -> list[str]:
    return [r["hostname"] for r in rows]


def test_linux_pc_silent_past_threshold_is_unreachable() -> None:
    docs = [_pc("ubuntu-01", "linux", age_s=STALE), _pc("ubuntu-02", "linux", age_s=FRESH)]
    reachable, missing = reachability.classify_agent_endpoints(docs, now=NOW, window_seconds=WINDOW)
    assert _hosts(missing) == ["ubuntu-01"]
    assert _hosts(reachable) == ["ubuntu-02"]


def test_linux_pc_that_never_reported_is_unreachable() -> None:
    doc = _pc("debian-12", "linux", age_s=0)
    doc["last_heartbeat"] = None
    _reachable, missing = reachability.classify_agent_endpoints([doc], now=NOW, window_seconds=WINDOW)
    assert _hosts(missing) == ["debian-12"]


def test_threshold_defaults_to_pilot_unreachable_seconds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "PILOT_UNREACHABLE_SECONDS", 120)
    docs = [_pc("ubuntu-01", "linux", age_s=180), _pc("ubuntu-02", "linux", age_s=60)]
    reachable, missing = reachability.classify_agent_endpoints(docs, now=NOW)
    assert _hosts(missing) == ["ubuntu-01"]
    assert _hosts(reachable) == ["ubuntu-02"]


@pytest.mark.parametrize("os_name", ["darwin", "macOS 14", "", None, "freebsd", "android"])
def test_macos_or_unknown_os_never_raises(os_name: Any) -> None:
    reachable, missing = reachability.classify_agent_endpoints(
        [_pc("other", os_name, age_s=STALE)], now=NOW, window_seconds=WINDOW
    )
    assert reachable == [] and missing == []
    assert reachability.is_alert_os(os_name) is False


@pytest.mark.parametrize("os_name", ["linux", "Linux", "windows", "Windows 11"])
def test_windows_and_linux_are_alert_os(os_name: str) -> None:
    assert reachability.is_alert_os(os_name) is True


def test_windows_rows_classify_as_before() -> None:
    docs = [
        _pc("WIN-OK", "windows", age_s=FRESH),
        _pc("WIN-STALE", "Windows 11", age_s=STALE),
        _pc("WIN-REVOKED", "windows", age_s=STALE, status="revoked"),
        _pc("ubuntu-01", "linux", age_s=STALE),
    ]
    win_ok, win_missing = reachability.classify_windows_endpoints(docs, now=NOW, window_seconds=WINDOW)
    all_ok, all_missing = reachability.classify_agent_endpoints(docs, now=NOW, window_seconds=WINDOW)
    assert _hosts(win_ok) == ["WIN-OK"] and _hosts(win_missing) == ["WIN-STALE"]
    # The alert set is the Windows set plus Linux, in fleet order; Windows rows are untouched.
    assert _hosts(all_ok) == ["WIN-OK"]
    assert _hosts(all_missing) == ["WIN-STALE", "ubuntu-01"]


def test_browser_fleet_stays_windows_only() -> None:
    docs = [_pc("ubuntu-01", "linux", age_s=STALE), _pc("ubuntu-02", "linux", age_s=FRESH)]
    assert reachability.classify_windows_endpoints(docs, now=NOW, window_seconds=WINDOW) == ([], [])


class _Svc:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def publish(self, event_id: str, **fields: Any) -> None:
        self.calls.append((event_id, fields))


async def _sync(monkeypatch: pytest.MonkeyPatch, docs: list[dict[str, Any]]) -> _Svc:
    from sidecar.app.notifications import service as notif_service
    from sidecar.app.pilot import store as endpoint_store

    svc = _Svc()
    monkeypatch.setattr(endpoint_store, "list_endpoints", AsyncMock(return_value=docs))
    monkeypatch.setattr(notif_service, "get_notification_service", lambda: svc)
    monkeypatch.setattr(reachability, "utc_now", lambda: NOW)
    monkeypatch.setattr(config, "PILOT_UNREACHABLE_SECONDS", WINDOW)
    await reachability.sync_unreachable_notification("global")
    return svc


@pytest.mark.asyncio
async def test_silent_linux_pc_raises_endpoint_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    svc = await _sync(monkeypatch, [_pc("ubuntu-01", "linux", age_s=STALE)])
    assert len(svc.calls) == 1
    event_id, fields = svc.calls[0]
    assert event_id == "endpoint.unreachable"
    assert fields["active"] is True
    assert fields["count"] == 1
    assert fields["detail"] == "ubuntu-01 (Linux, last 22 Dec 2026, 11:44 UTC)"


@pytest.mark.asyncio
async def test_linux_alert_has_the_windows_shape_and_severity(monkeypatch: pytest.MonkeyPatch) -> None:
    """Same event, same fields, no severity override: the catalog default applies to both.

    Round 2: the detail names each PC's OS, so only the detail differs.
    """
    win = await _sync(monkeypatch, [_pc("PC-01", "windows", age_s=STALE)])
    lin = await _sync(monkeypatch, [_pc("PC-01", "linux", age_s=STALE)])
    (win_id, win_fields), (lin_id, lin_fields) = win.calls[0], lin.calls[0]
    assert len(win.calls) == len(lin.calls) == 1
    assert win_id == lin_id == "endpoint.unreachable"
    assert {k: v for k, v in win_fields.items() if k != "detail"} == {
        k: v for k, v in lin_fields.items() if k != "detail"
    }
    assert win_fields["detail"] == "PC-01 (Windows, last 22 Dec 2026, 11:44 UTC)"
    assert lin_fields["detail"] == "PC-01 (Linux, last 22 Dec 2026, 11:44 UTC)"
    assert "severity" not in lin_fields


@pytest.mark.asyncio
async def test_silent_macos_or_unknown_pc_clears_the_alert(monkeypatch: pytest.MonkeyPatch) -> None:
    svc = await _sync(monkeypatch, [_pc("mac-01", "darwin", age_s=STALE), _pc("odd-01", "", age_s=STALE)])
    assert svc.calls == [("endpoint.unreachable", {"active": False, "detail": "all_reachable", "count": 0})]


def _heartbeat_client(monkeypatch: pytest.MonkeyPatch, calls: list[str]) -> TestClient:
    monkeypatch.setattr(pilot_routes, "_load_public_key", lambda: "pem")
    monkeypatch.setattr(
        pilot_routes, "decode_local_service_jwt", lambda *a, **k: {"device_id": "d1", "tenant_id": "t1"}
    )
    monkeypatch.setattr(
        pilot_routes.store,
        "get_endpoint",
        AsyncMock(return_value={"device_id": "d1", "status": "active", "token_gen": 0}),
    )
    monkeypatch.setattr(pilot_routes, "enforce_pilot_license", AsyncMock())
    monkeypatch.setattr(pilot_routes.store, "record_heartbeat", AsyncMock(return_value=True))

    async def _sync_spy(tenant_id: str = "global") -> None:
        calls.append(tenant_id)

    monkeypatch.setattr(reachability, "sync_unreachable_notification", _sync_spy)
    return TestClient(app)


@pytest.mark.parametrize(
    ("os_name", "refreshed"),
    [("linux", True), ("windows", True), ("Windows 11", True), ("darwin", False), ("freebsd", False), (None, False)],
)
def test_heartbeat_refreshes_the_alert_for_windows_and_linux(
    monkeypatch: pytest.MonkeyPatch, os_name: str | None, refreshed: bool
) -> None:
    calls: list[str] = []
    client = _heartbeat_client(monkeypatch, calls)
    body: dict[str, Any] = {"hostname": "pc-1"}
    if os_name is not None:
        body["os"] = os_name
    r = client.post("/pilot/heartbeat", headers={"Authorization": "Bearer x.y.z"}, json=body)
    assert r.status_code == 200
    assert calls == (["t1"] if refreshed else [])


# ---------- Round 2 (CTO): OS-neutral wording, the OS named in the body ----------


def test_detail_names_each_pcs_os_and_keeps_the_cap() -> None:
    rows = [_pc(f"pc-{i}", "linux" if i % 2 else "Windows 11", age_s=STALE) for i in range(10)]
    rows[0]["last_heartbeat"] = None
    detail = reachability.unreachable_detail(rows)
    assert detail.startswith("pc-0 (Windows, last never), pc-1 (Linux, last 22 Dec 2026, 11:44 UTC), ")
    assert detail.endswith(", +2 more")


def test_alert_summary_is_os_neutral_with_the_same_severity() -> None:
    from sidecar.app.notifications.catalog import EVENT_CATALOG, render_summary
    from sidecar.app.notifications.types import Severity

    entry = EVENT_CATALOG["endpoint.unreachable"]
    assert entry.default_severity == Severity.WARNING
    text = render_summary("endpoint.unreachable", {"detail": "ubuntu-01 (Linux, last never)"})
    assert text == "PC unreachable: ubuntu-01 (Linux, last never)"
    assert "Windows endpoint" not in text


def test_inbox_title_is_os_neutral_and_the_body_names_the_os() -> None:
    from sidecar.app.notifications.inbox import guidance

    title, body = guidance("endpoint.unreachable")
    assert title == "PCs not reporting"
    assert "Windows" in body and "Linux" in body


# ---------- Round 3 (CTO): the stale appliance copy of the browser catalog test ----------


def test_appliance_copy_of_the_browser_catalog_test_matches_the_suite() -> None:
    """``scripts/appliance/test_browser_catalog.py`` is a byte copy of the suite file; nothing runs it.

    It kept the old "Windows endpoint unreachable" text; keep both in step while the copy exists.
    """
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    copy = (root / "scripts/appliance/test_browser_catalog.py").read_text(encoding="utf-8")
    suite = (root / "sidecar/tests/test_browser_catalog.py").read_text(encoding="utf-8")
    assert "Windows endpoint unreachable" not in copy
    assert copy == suite
