"""W9-5 §5.1: relay mail never sends a password in clear.

``security == "none"`` with a login (user name or a new password) is refused on save (422) and on
send (nothing is submitted, before any connection). Lab boxes keep ``none`` without a login.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app.mail_engine import outbound
from sidecar.app.mail_engine import settings as ms
from sidecar.tests import w9_5_chat_harness as h

PASSWORD = "W95CANARY-smtp-password"
_AUTH = {"X-SWG-Internal-Token": "fixture-engine-token"}


@pytest.fixture
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.mail_engine import service

    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    monkeypatch.setenv("MAIL_ENGINE_TOKEN", "fixture-engine-token")
    store = h.FakeChatColl()
    monkeypatch.setattr(ms, "_coll", lambda: store)
    return TestClient(service.app), store


@pytest.mark.parametrize(
    "body",
    [
        {"host": "relay.example.test", "port": 25, "security": "none", "username": "alerts", "password": PASSWORD,
         "from_addr": "swg@example.test"},
        {"host": "relay.example.test", "port": 25, "security": "none", "username": "alerts",
         "from_addr": "swg@example.test"},
        {"host": "relay.example.test", "port": 25, "security": "none", "password": PASSWORD,
         "from_addr": "swg@example.test"},
    ],
)
def test_no_tls_with_a_login_is_refused_on_save(engine, body: dict) -> None:
    client, store = engine
    r = client.put("/v1/settings", json=body, headers=_AUTH)
    assert r.status_code == 422, (r.status_code, r.text)
    assert PASSWORD not in r.text
    assert "none" in r.text.lower() and "login" in r.text.lower()
    assert store.docs == {}, "nothing saved"


@pytest.mark.parametrize("security", ["starttls", "ssl"])
def test_tls_with_a_login_is_saved(engine, security: str) -> None:
    client, store = engine
    r = client.put("/v1/settings", json={"host": "relay.example.test", "port": 587, "security": security,
                                         "username": "alerts", "password": PASSWORD,
                                         "from_addr": "swg@example.test"}, headers=_AUTH)
    assert r.status_code == 200, r.text
    assert PASSWORD not in r.text and store.docs


def test_a_lab_box_keeps_none_without_a_login(engine) -> None:
    client, store = engine
    r = client.put("/v1/settings", json={"host": "mailpit", "port": 1025, "security": "none",
                                         "from_addr": "swg@lab.test"}, headers=_AUTH)
    assert r.status_code == 200, r.text
    assert r.json()["security"] == "none" and store.docs


def _settings(**kw):
    s = {"host": "relay.example.test", "port": 25, "security": "none", "username": "alerts",
         "password": PASSWORD, "from_addr": "swg@example.test"}
    s.update(kw)

    async def _load():
        return s

    return _load


@pytest.mark.parametrize("over", [{}, {"password": ""}])
def test_the_send_path_refuses_a_login_without_tls(monkeypatch, tmp_path, over: dict) -> None:
    """Also covers the .env bootstrap (REPORT_SMTP_STARTTLS=false with REPORT_SMTP_USER)."""
    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "k" / "settings.key"))
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    submitted: list = []
    monkeypatch.setattr(outbound, "_submit", lambda s, m: submitted.append(m))
    monkeypatch.setattr(ms, "load", _settings(**over))
    out = asyncio.run(outbound.send(to=["it@customer.test"], subject="s", text="t"))
    assert submitted == [], "nothing may be submitted"
    assert out["status"] == "failed" and out["reason"] == "clear_login_refused", out
    assert PASSWORD not in str(out)


def test_the_bootstrap_without_tls_and_with_a_user_is_refused_on_send(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "k" / "settings.key"))
    monkeypatch.setenv("REPORT_SMTP_HOST", "relay.example.test")
    monkeypatch.setenv("REPORT_SMTP_FROM", "swg@example.test")
    monkeypatch.setenv("REPORT_SMTP_STARTTLS", "false")
    monkeypatch.setenv("REPORT_SMTP_USER", "alerts")
    monkeypatch.setenv("REPORT_SMTP_PASSWORD", PASSWORD)
    monkeypatch.setattr(ms, "_coll", lambda: None)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    submitted: list = []
    monkeypatch.setattr(outbound, "_submit", lambda s, m: submitted.append(m))
    out = asyncio.run(outbound.send(to=["it@customer.test"], subject="s", text="t"))
    assert submitted == [] and out["reason"] == "clear_login_refused"


def test_none_without_a_login_still_sends(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "k" / "settings.key"))
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    submitted: list = []
    monkeypatch.setattr(outbound, "_submit", lambda s, m: submitted.append(m))
    monkeypatch.setattr(ms, "load", _settings(username="", password=""))
    out = asyncio.run(outbound.send(to=["it@customer.test"], subject="s", text="t"))
    assert out["status"] == "sent" and len(submitted) == 1


def test_the_submit_itself_never_logs_in_without_tls() -> None:
    """Last line of defence: _submit refuses before it opens a connection."""
    s = {"host": "relay.example.test", "port": 25, "security": "none", "username": "alerts", "password": PASSWORD}
    with pytest.raises(outbound.ClearLoginRefused):
        outbound._submit(s, None)
