"""W9-5 (CTO Q2, Q7): PagerDuty is sent by Alertmanager only; the console keeps its key and shows its state.

- ``PUT /admin/mail/pagerduty`` writes the routing key into the shared key volume (the file
  Alertmanager reads with ``routing_key_file``, mounted read-only there), 0640, atomically. It never
  answers, logs or audits the key. ``DELETE`` removes it. Both go through ``guarded_admin_change``:
  with the trail down nothing is written or removed.
- ``GET /admin/mail/pagerduty`` says whether the key is saved and whether the running Alertmanager
  sends to PagerDuty (its loaded configuration), with its PagerDuty notification counters. Alertmanager
  exposes counters, not a last result, so ``last_result`` is null with that said in plain words.
- CTO Q11: a region, ``us`` (default) or ``eu``, no free-form URL. CTO Q12: the console never restarts
  or reloads Alertmanager, and never says "active" before Alertmanager reports the PagerDuty receiver
  loaded with the saved region's endpoint: until then "saved, waiting for the alert service".
- A layout without the key volume (Lite) is "not available": nothing is written.

Alertmanager is a fake (httpx MockTransport); nothing opens a socket.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import stat
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env

PD = "/admin/mail/pagerduty"
KEY = "W95CANARYpagerdutyrout1"
DEFAULT_CONFIG = (f"global:\n  pagerduty_url: https://events.pagerduty.com/v2/enqueue\n"
                  "route:\n  receiver: ui-only\nreceivers:\n  - name: ui-only\n")
US_URL = "https://events.pagerduty.com/v2/enqueue"
EU_URL = "https://events.eu.pagerduty.com/v2/enqueue"


def pd_config(url: str = US_URL) -> str:
    """Alertmanager's ``config.original`` as /api/v2/status gives it (the global PagerDuty URL is
    always there, also without a PagerDuty receiver)."""
    return (
        f"global:\n  pagerduty_url: {US_URL}\nroute:\n  receiver: pagerduty\nreceivers:\n"
        "  - name: pagerduty\n    pagerduty_configs:\n"
        f"      - routing_key_file: /etc/alertmanager/pagerduty/routing.key\n        url: {url}\n"
    )


PD_CONFIG = pd_config()
METRICS = (
    "# HELP alertmanager_notifications_total The total number of attempted notifications.\n"
    'alertmanager_notifications_total{integration="pagerduty"} 7\n'
    'alertmanager_notifications_total{integration="webhook"} 40\n'
    'alertmanager_notifications_failed_total{integration="pagerduty",reason="clientError"} 1\n'
    'alertmanager_notifications_failed_total{integration="pagerduty",reason="serverError"} 2\n'
    'alertmanager_notifications_failed_total{integration="webhook",reason="other"} 9\n'
)


class FakeAlertmanager:
    def __init__(self) -> None:
        self.config = DEFAULT_CONFIG
        self.metrics = METRICS
        self.down = False
        self.paths: list[str] = []
        self.calls: list[tuple[str, str]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        self.calls.append((request.method, request.url.path))
        if self.down:
            raise httpx.ConnectError("connection refused", request=request)
        if request.url.path == "/api/v2/status":
            return httpx.Response(200, json={"config": {"original": self.config}})
        if request.url.path == "/metrics":
            return httpx.Response(200, text=self.metrics)
        return httpx.Response(404)


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from sidecar.app.mail import pagerduty
    from sidecar.app.modules import effective

    session_env(monkeypatch, tmp_path, [account("root", ["superadmin"]), account("ops", ["admin"]),
                                        account("aud", ["auditor"])])
    monkeypatch.setattr(effective, "module_enabled", lambda _module_id: True)
    key_dir = tmp_path / "alertmanager-pagerduty"
    key_dir.mkdir()
    monkeypatch.setattr(pagerduty, "KEY_DIR", key_dir)
    am = FakeAlertmanager()
    monkeypatch.setattr(pagerduty, "_client",
                        lambda: httpx.AsyncClient(transport=httpx.MockTransport(am.handler), timeout=3.0))
    monkeypatch.setenv("ALERTMANAGER_URL", "http://alertmanager.test:9093")
    rows: list[dict] = []
    real = admin_audit_chain.record_admin_change

    async def record(*a, **k):
        rows.append(copy.deepcopy(k))
        return await real(*a, **k)

    monkeypatch.setattr(admin_audit_chain, "record_admin_change", record)
    return key_dir, am, rows


def _assert_says_restart(out: dict) -> None:
    """CTO Q12: a waiting state says it applies when the alert service restarts, and how."""
    assert "waiting for the alert service" in out["message"]
    assert "applies when the alert service restarts" in out["message"]
    how = out["apply"]
    assert how["support_action"] == "restart" and "alertmanager" in how["container"]
    assert "restart-stack" in how["not"], "restart-stack leaves an unchanged Alertmanager running"
    assert how["doc"] == "docs/ops/breakglass.md"


def _status(client, sid) -> dict:
    r = client.get(PD, headers=cookie_header(sid))
    assert r.status_code == 200, r.text
    assert KEY not in r.text
    return r.json()


def test_not_configured_until_a_key_is_saved(env) -> None:
    with TestClient(app_main.app) as client:
        sid = login(client, "ops")[1]
        out = _status(client, sid)
    assert out["state"] == "not_configured" and out["key_saved"] is False
    assert out["alert_service"] == "reachable" and out["active"] is False


def test_saving_the_key_writes_the_file_alertmanager_reads_and_never_echoes_it(env, caplog) -> None:
    key_dir, am, rows = env
    caplog.set_level(logging.DEBUG)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(PD, json={"routing_key": KEY}, headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert KEY not in r.text
        assert r.json()["state"] == "saved_waiting_for_alert_service", "Alertmanager picks the receiver when it starts"
        _assert_says_restart(r.json())
        out = _status(client, sid)
    key_file = key_dir / "routing.key"
    assert key_file.read_text(encoding="ascii") == KEY
    assert stat.S_IMODE(os.stat(key_file).st_mode) == 0o640
    assert sorted(p.name for p in key_dir.iterdir()) == ["region", "routing.key"], "no temporary file left"
    assert (key_dir / "region").read_text(encoding="ascii") == "us", "US unless EU is asked for"
    assert out["key_saved"] is True and out["state"] == "saved_waiting_for_alert_service"
    assert out["region"] == "us"
    saved = [r["details"]["state"] for r in rows if r.get("action") == "mail.pagerduty_key_saved"]
    assert saved == ["started", "completed"]
    assert KEY not in json.dumps(rows, default=str), "key in an audit row"
    assert KEY not in caplog.text, "key in the log"


def test_active_when_the_running_alertmanager_sends_to_pagerduty_with_its_counters(env) -> None:
    key_dir, am, _rows = env
    (key_dir / "routing.key").write_text(KEY, encoding="ascii")
    am.config = PD_CONFIG
    with TestClient(app_main.app) as client:
        out = _status(client, login(client, "ops")[1])
    assert out["state"] == "active" and out["active"] is True
    assert out["notifications"] == {"attempted": 7, "failed": 3}
    assert out["last_result"] is None and "counts" in out["last_result_note"]


def test_alertmanager_down_is_said_not_guessed(env) -> None:
    key_dir, am, _rows = env
    (key_dir / "routing.key").write_text(KEY, encoding="ascii")
    am.down = True
    with TestClient(app_main.app) as client:
        out = _status(client, login(client, "ops")[1])
    assert out["state"] == "alert_service_unreachable" and out["alert_service"] == "unreachable"
    assert out["key_saved"] is True and out["active"] is None and out["notifications"] is None


def test_removed_key_while_alertmanager_still_sends_says_waiting(env) -> None:
    key_dir, am, rows = env
    (key_dir / "routing.key").write_text(KEY, encoding="ascii")
    am.config = PD_CONFIG
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.delete(PD, headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert r.json()["state"] == "removed_waiting_for_alert_service"
        _assert_says_restart(r.json())
    assert not (key_dir / "routing.key").exists()
    removed = [r["details"]["state"] for r in rows if r.get("action") == "mail.pagerduty_key_removed"]
    assert removed == ["started", "completed"]


def test_trail_down_means_nothing_is_written_or_removed(env, monkeypatch) -> None:
    key_dir, _am, _rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        monkeypatch.setattr(admin_audit_chain, "record_admin_change",
                            AsyncMock(side_effect=RuntimeError("trail down")))
        assert client.put(PD, json={"routing_key": KEY}, headers=cookie_header(sid)).status_code == 503
        assert not (key_dir / "routing.key").exists()
        (key_dir / "routing.key").write_text("kept", encoding="ascii")
        assert client.delete(PD, headers=cookie_header(sid)).status_code == 503
    assert (key_dir / "routing.key").read_text(encoding="ascii") == "kept"


@pytest.mark.parametrize("bad", ["short", f"{KEY}/../x", f"{KEY} ", "x" * 65, f"{KEY}\n"])
def test_a_bad_key_is_refused_without_echo_and_nothing_is_written(env, bad: str) -> None:
    key_dir, _am, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(PD, json={"routing_key": bad}, headers=cookie_header(sid))
    assert r.status_code == 422, r.text
    assert bad.strip() not in r.text
    assert list(key_dir.iterdir()) == []
    assert [r["details"]["state"] for r in rows if r.get("action") == "mail.pagerduty_key_saved"] in (
        [], ["started", "failed"])


def test_only_a_superadmin_changes_the_key_and_an_admin_reads_the_state(env) -> None:
    key_dir, _am, _rows = env
    with TestClient(app_main.app) as client:
        ops = login(client, "ops")[1]
        assert client.put(PD, json={"routing_key": KEY}, headers=cookie_header(ops)).status_code == 403
        assert client.delete(PD, headers=cookie_header(ops)).status_code == 403
        assert client.get(PD, headers=cookie_header(ops)).status_code == 200
        aud = login(client, "aud")[1]
        assert client.get(PD, headers=cookie_header(aud)).status_code == 403
    assert list(key_dir.iterdir()) == []


def test_a_layout_without_the_key_volume_is_not_available(env, monkeypatch, tmp_path) -> None:
    from sidecar.app.mail import pagerduty

    monkeypatch.setattr(pagerduty, "KEY_DIR", tmp_path / "absent")
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert _status(client, sid)["state"] == "not_available"
        r = client.put(PD, json={"routing_key": KEY}, headers=cookie_header(sid))
        assert r.status_code == 409 and KEY not in r.text
    assert not (tmp_path / "absent").exists()


def test_the_pagerduty_routes_are_in_the_mail_control_router() -> None:
    from sidecar.app.mail.routes import router

    paths = {(m, r.path) for r in router.routes for m in getattr(r, "methods", ())}
    assert {("GET", PD), ("PUT", PD), ("DELETE", PD)} <= paths
    assert ("control", router) in app_main.ROUTER_GROUPS


def test_eu_is_saved_and_active_only_when_alertmanager_loaded_the_eu_endpoint(env) -> None:
    key_dir, am, _rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(PD, json={"routing_key": KEY, "region": "eu"}, headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert (key_dir / "region").read_text(encoding="ascii") == "eu"
        am.config = pd_config(US_URL)
        out = _status(client, sid)
        assert out["state"] == "saved_waiting_for_alert_service", "loaded US while EU is saved"
        assert out["region"] == "eu" and out["region_loaded"] == "us"
        assert out["active"] is False
        _assert_says_restart(out)
        am.config = pd_config(EU_URL)
        out = _status(client, sid)
    assert out["state"] == "active" and out["region_loaded"] == "eu"


@pytest.mark.parametrize("body", [
    {"routing_key": KEY, "region": "mars"},
    {"routing_key": KEY, "region": "EU"},
    {"routing_key": KEY, "region": "https://events.example.invalid/v2/enqueue"},
    {"routing_key": KEY, "url": "https://events.example.invalid/v2/enqueue"},
])
def test_no_other_region_and_no_free_form_url(env, body: dict) -> None:
    key_dir, _am, _rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(PD, json=body, headers=cookie_header(sid))
    assert r.status_code == 422 and KEY not in r.text and "example.invalid" not in r.text
    assert list(key_dir.iterdir()) == []


def test_a_new_key_with_the_receiver_loaded_is_active_without_restart_or_reload(env) -> None:
    """Measured on the pinned Alertmanager v0.27.0 (design §6.3): it reads routing_key_file on every
    notification, so a rotated key is used by the next page. The console never restarts or reloads it."""
    key_dir, am, _rows = env
    (key_dir / "routing.key").write_text("OldKeyOldKeyOldKeyOldKey", encoding="ascii")
    am.config = PD_CONFIG
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(PD, json={"routing_key": KEY}, headers=cookie_header(sid))
        assert r.status_code == 200 and r.json()["state"] == "active", r.text
        assert client.delete(PD, headers=cookie_header(sid)).status_code == 200
    assert {m for m, _p in am.calls} == {"GET"}, f"the console changed Alertmanager: {am.calls}"
    assert "/-/reload" not in am.paths


def test_active_never_comes_from_the_saved_key_alone(env) -> None:
    """Never "active" before Alertmanager reports the receiver with the saved region: not after a save,
    not with another region loaded, not with Alertmanager down; "active" says no restart is needed."""
    key_dir, am, _rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(PD, json={"routing_key": KEY, "region": "eu"}, headers=cookie_header(sid))
        assert r.json()["state"] != "active" and r.json()["active"] is False
        am.config = pd_config(US_URL)
        assert _status(client, sid)["active"] is False
        am.down = True
        assert _status(client, sid)["active"] is None
        am.down, am.config = False, pd_config(EU_URL)
        out = _status(client, sid)
    assert out["state"] == "active" and out["active"] is True
    assert "restarts" not in out["message"] and out.get("apply") is None
