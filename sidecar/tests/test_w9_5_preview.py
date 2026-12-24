"""W9-5 §3: the preview is the sent body; no user name by default (R4); severity kept (LABA-17).

Fixture alerts: a DLP flag that names a person (display name, UPN, ``DOMAIN\\user``, PC owner) and a
system alert. Never ``endpoint.unreachable`` (W7 rewords it).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.tests import w9_5_chat_harness as h

pytest.importorskip("apprise")

PERSON = "Samira Haddad"
UPN = "samira.haddad@corp.example"
SAM = "CORP\\shaddad"
DLP_ALERT = {
    "title": "[Amastan · Security] Files flagged as a possible data leak",
    "body": f"{PERSON} ({UPN}, {SAM}) sent payroll-2026.xlsx to files.example.net from PC-0042.\n"
            f"PC owner: {PERSON}.",
    "severity": "warning",
    "state": "open",
    "people": {"user": PERSON, "upn": UPN, "pc_owner": PERSON},
}
SYSTEM_ALERT = {
    "title": "[Amastan · System] Disk almost full",
    "body": "/var/log is 93 % full on this appliance.",
    "severity": "critical",
    "state": "open",
}
_AUTH = {"X-SWG-Internal-Token": "fixture-engine-token"}


@pytest.fixture
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.mail_engine import chat, outbound, service
    from sidecar.app.workers import siem_forwarder

    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    monkeypatch.setenv("MAIL_ENGINE_TOKEN", "fixture-engine-token")
    monkeypatch.setattr(database_mod, "mongo_collection", None)
    store = h.FakeChatColl()
    monkeypatch.setattr(chat, "_coll", lambda: store)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    monkeypatch.setattr(siem_forwarder, "_resolve_all", h.fake_resolver())
    posts = h.install_recorder(monkeypatch)
    asyncio.run(chat.add_channel(dict(h.FORMS["slack"]), actor="root"))
    return TestClient(service.app), posts


def _send(alert: dict) -> None:
    from sidecar.app.mail_engine import chat

    out = asyncio.run(chat.notify(**alert))
    assert out["status"] == "sent", out


def test_the_preview_alerts_are_a_dlp_flag_with_a_person_and_a_system_alert() -> None:
    from sidecar.app.mail_engine import chat

    kinds = [a.get("people") is not None for a in chat.PREVIEW_ALERTS]
    assert kinds == [True, False]
    assert not any("endpoint.unreachable" in json.dumps(a) for a in chat.PREVIEW_ALERTS)


@pytest.mark.parametrize("include_names", [False, True])
def test_the_preview_equals_the_sent_body(engine, include_names: bool) -> None:
    from sidecar.app.mail_engine import chat

    client, posts = engine
    if include_names:
        asyncio.run(chat.set_privacy(0, True, actor="root"))
    r = client.post("/v1/chat/preview", json={"type": "slack", "include_names": include_names}, headers=_AUTH)
    assert r.status_code == 200, r.text
    preview = r.json()
    assert preview["service"] == "Slack" and preview["leaves_network"] is True
    assert len(preview["samples"]) == len(chat.PREVIEW_ALERTS)
    for alert, shown in zip(chat.PREVIEW_ALERTS, preview["samples"]):
        _send(dict(alert))
        sent = posts[-1]
        assert {"title": sent["title"], "body": sent["body"], "notify_type": sent["notify_type"]} == shown


def test_no_user_name_or_upn_by_default(engine) -> None:
    _client, posts = engine
    _send(dict(DLP_ALERT))
    _send(dict(DLP_ALERT))
    first, second = posts[-2], posts[-1]
    text = first["title"] + "\n" + first["body"]
    for leak in (PERSON, "Samira", "Haddad", UPN, "samira.haddad", "shaddad"):
        assert leak not in text, f"{leak!r} reached the channel: {text}"
    assert "U-" in first["body"]
    assert first["body"] == second["body"], "the same person gets the same code (a SOC can correlate)"
    assert "payroll-2026.xlsx" in first["body"] and "PC-0042" in first["body"], "only people are replaced"


def test_an_upn_in_free_text_is_replaced_even_without_people(engine) -> None:
    _client, posts = engine
    _send({"title": "t", "body": f"Contact {UPN} or CORP\\shaddad", "severity": "info"})
    assert UPN not in posts[-1]["body"] and "shaddad" not in posts[-1]["body"]


def test_names_are_sent_only_after_the_switch(engine) -> None:
    from sidecar.app.mail_engine import chat

    _client, posts = engine
    asyncio.run(chat.set_privacy(0, True, actor="root"))
    _send(dict(DLP_ALERT))
    assert PERSON in posts[-1]["body"] and UPN in posts[-1]["body"]


def test_the_preview_needs_no_secret_and_refuses_an_unknown_type(engine) -> None:
    client, _posts = engine
    r = client.post("/v1/chat/preview", json={"type": "sms"}, headers=_AUTH)
    assert r.status_code == 422
    r = client.post("/v1/chat/preview", json={"type": "telegram"}, headers=_AUTH)
    assert r.status_code == 200 and r.json()["samples"]


@pytest.mark.parametrize(
    "severity,state,expected",
    [("critical", "open", "failure"), ("warning", "open", "warning"), ("info", "open", "info"),
     ("critical", "cleared", "success"), (None, None, "info"), ("bogus", "open", "info")],
)
def test_severity_mapping_is_kept(engine, severity, state, expected) -> None:
    from sidecar.app.mail_engine import chat

    _client, posts = engine
    assert chat.notify_type_for(severity, state) == expected
    kw = {k: v for k, v in (("severity", severity), ("state", state)) if v is not None}
    _send({"title": "t", "body": "b", **kw})
    assert posts[-1]["notify_type"] == expected


def test_mongodb_down_arrives_as_critical_on_the_direct_path(engine) -> None:
    from sidecar.app.mail_engine import direct_alerts

    _client, posts = engine
    direct_alerts.remember_channels([h.SLACK_URL])
    payload = {"alerts": [{"status": "firing", "labels": {"alertname": "MongoDBDown", "severity": "critical",
                                                         "delivery": "direct"},
                           "annotations": {"summary": "Database (MongoDB) not answering"}}]}
    code, out = asyncio.run(direct_alerts.deliver(payload))
    assert code == 200, out
    assert posts[-1]["notify_type"] == "failure"
    payload["alerts"][0]["status"] = "resolved"
    asyncio.run(direct_alerts.deliver(payload))
    assert posts[-1]["notify_type"] == "success"
