"""W9-5 §4 and §7: console routes for chat channels (sidecar ``/admin/mail/*`` -> mail engine).

- Every change (add, remove, privacy, test) goes through ``guarded_admin_change``: with the audit
  trail down nothing is saved and nothing is sent (R2).
- ``POST /admin/mail/chat/{index}/test`` posts to that channel only; its result is kept as the
  channel's last-sent / last-error.
- No secret in a response, an audit row or the log. The routes stay in the control group.

The sidecar's real mail client talks to the real engine app in-process (ASGI); only Apprise, the
channel store and DNS are fakes.
"""

from __future__ import annotations

import copy
import json
import logging
import types
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import main as app_main
from sidecar.tests import w9_5_chat_harness as h
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env

pytest.importorskip("apprise")

CHAT = "/admin/mail/chat"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from sidecar.app.mail import client as mail_client
    from sidecar.app.mail_engine import chat, outbound, service
    from sidecar.app.modules import effective
    from sidecar.app.workers import siem_forwarder

    session_env(monkeypatch, tmp_path, [account("root", ["superadmin"]), account("ops", ["admin"]),
                                        account("aud", ["auditor"])])
    monkeypatch.setattr(effective, "module_enabled", lambda _module_id: True)
    monkeypatch.setenv("MAIL_ENGINE_URL", "http://mail-engine.test")
    monkeypatch.setenv("MAIL_ENGINE_TOKEN", "fixture-engine-token")
    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    store = h.FakeChatColl()
    monkeypatch.setattr(chat, "_coll", lambda: store)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    monkeypatch.setattr(siem_forwarder, "_resolve_all", h.fake_resolver())

    def _client(*, timeout=None, **_kw):
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=service.app), timeout=timeout)

    monkeypatch.setattr(mail_client, "httpx", types.SimpleNamespace(AsyncClient=_client, HTTPError=httpx.HTTPError))
    posts = h.install_recorder(monkeypatch)
    rows: list[dict] = []
    real = admin_audit_chain.record_admin_change

    async def record(*a, **k):
        rows.append(copy.deepcopy(k))
        return await real(*a, **k)

    monkeypatch.setattr(admin_audit_chain, "record_admin_change", record)
    return store, posts, rows


def _add(client, sid, kind: str):
    return client.post(CHAT, json=h.FORMS[kind], headers=cookie_header(sid))


def test_the_mail_routes_are_a_control_router() -> None:
    from sidecar.app.mail.routes import router

    assert ("control", router) in app_main.ROUTER_GROUPS


def test_trail_down_means_add_remove_privacy_and_test_change_nothing(env, monkeypatch) -> None:
    store, posts, _rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert _add(client, sid, "slack").status_code == 200
        before = copy.deepcopy(store.docs)
        monkeypatch.setattr(admin_audit_chain, "record_admin_change",
                            AsyncMock(side_effect=RuntimeError("trail down")))
        assert _add(client, sid, "google_chat").status_code == 503
        assert client.delete(f"{CHAT}/0", headers=cookie_header(sid)).status_code == 503
        assert client.put(f"{CHAT}/0/privacy", json={"include_names": True},
                          headers=cookie_header(sid)).status_code == 503
        assert client.post(f"{CHAT}/0/test", headers=cookie_header(sid)).status_code == 503
        assert client.post(f"{CHAT}/test", headers=cookie_header(sid)).status_code == 503
    assert store.docs == before
    assert posts == [], "nothing is sent while the trail is down"


def test_the_test_for_channel_1_does_not_post_to_channel_0(env) -> None:
    from sidecar.app.mail_engine import chat

    store, posts, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert _add(client, sid, "slack").status_code == 200
        assert _add(client, sid, "google_chat").status_code == 200
        r = client.post(f"{CHAT}/1/test", headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "sent"
        # One post, to the Google Chat space only (the stored link is Apprise's own form of it).
        assert [[chat.check_url(u) for u in p["urls"]] for p in posts] == [["google_chat"]]
        assert posts[0]["urls"][0].startswith(h.GCHAT_URL)

        listed = client.get(CHAT, headers=cookie_header(sid)).json()["channels"]
        assert listed[1]["last_result"] == "sent" and listed[1]["last_sent_at"]
        assert listed[0].get("last_result") is None and not listed[0].get("last_sent_at")

        h.AppriseRecorder.answer = False
        r = client.post(f"{CHAT}/0/test", headers=cookie_header(sid))
        assert r.status_code == 200 and r.json()["status"] == "failed"
        listed = client.get(CHAT, headers=cookie_header(sid)).json()["channels"]
        assert listed[0]["last_result"] == "failed" and listed[0]["last_error"]
        assert listed[1]["last_result"] == "sent", "channel 1 keeps its own status"
    tested = [r for r in rows if r.get("action") == "mail.chat_channel_tested"]
    assert {r["details"]["state"] for r in tested} >= {"started", "completed"}


def test_an_admin_may_test_only_a_superadmin_may_change(env) -> None:
    store, posts, _rows = env
    with TestClient(app_main.app) as client:
        root = login(client, "root")[1]
        assert _add(client, root, "slack").status_code == 200
        ops = login(client, "ops")[1]
        assert _add(client, ops, "google_chat").status_code == 403
        assert client.delete(f"{CHAT}/0", headers=cookie_header(ops)).status_code == 403
        assert client.put(f"{CHAT}/0/privacy", json={"include_names": True},
                          headers=cookie_header(ops)).status_code == 403
        assert client.post(f"{CHAT}/0/test", headers=cookie_header(ops)).status_code == 200
        aud = login(client, "aud")[1]
        assert client.post(f"{CHAT}/0/test", headers=cookie_header(aud)).status_code == 403
    assert len(posts) == 1


@pytest.mark.parametrize("kind", sorted(h.FORMS))
def test_no_secret_in_a_response_a_trail_row_or_the_log(env, caplog, kind: str) -> None:
    _store, _posts, rows = env
    caplog.set_level(logging.DEBUG)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = _add(client, sid, kind)
        assert r.status_code == 200, r.text
        assert h.CANARY not in r.text
        listed = client.get(CHAT, headers=cookie_header(sid))
        assert h.CANARY not in listed.text
        assert client.post(f"{CHAT}/0/test", headers=cookie_header(sid)).status_code == 200
        bad = client.post(CHAT, json={**h.FORMS[kind], "type": "webhook", "url": f"http://x.example.test/{h.CANARY}"},
                          headers=cookie_header(sid))
        assert bad.status_code == 422 and h.CANARY not in bad.text
    added = [r for r in rows if r.get("action") == "mail.chat_channel_added"]
    assert added and added[-1]["details"].get("type") in (kind, "webhook")
    assert h.CANARY not in json.dumps(rows, default=str), "secret in an audit row"
    assert h.CANARY not in caplog.text, "secret in the log"


def test_the_privacy_switch_is_audited_with_old_and_new_value(env) -> None:
    store, _posts, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert _add(client, sid, "slack").status_code == 200
        r = client.put(f"{CHAT}/0/privacy", json={"include_names": True}, headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert r.json()["channels"][0]["include_names"] is True
    (done,) = [r for r in rows if r.get("action") == "mail.chat_channel_privacy_changed"
               and r["details"]["state"] == "completed"]
    assert done["details"]["include_names"] is True and done["details"]["previous"] is False
    assert done["details"]["index"] == 0 and done["details"]["type"] == "slack"


def test_a_refused_add_leaves_a_failed_trail_row_and_saves_nothing(env) -> None:
    store, _posts, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(CHAT, json={"url": f"json://10.0.0.5/{h.CANARY}x"}, headers=cookie_header(sid))
        assert r.status_code == 422 and "plain_http" in r.text and h.CANARY not in r.text
    assert store.docs == {}
    states = [r["details"]["state"] for r in rows if r.get("action") == "mail.chat_channel_added"]
    assert states == ["started", "failed"]


def test_the_old_url_body_still_works_through_the_same_check(env) -> None:
    store, _posts, _rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(CHAT, json={"url": h.SLACK_URL}, headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert r.json()["channels"][0]["type"] == "slack"
        r = client.post(CHAT, json={"url": f"{h.SLACK_URL}?verify=no"}, headers=cookie_header(sid))
        assert r.status_code == 422 and "verify_param" in r.text


# --- refused channels in the console (CTO Q1, Q2, Q8) -----------------------------------------------


def _store_links(store, links: list[str]) -> None:
    from sidecar.app.mail_engine import settings as ms

    store.docs["chat_channels"] = {"_id": "chat_channels", "urls_enc": ms.encrypt(json.dumps(links))}


def test_an_old_json_channel_is_listed_as_refused_and_never_sent_to(env) -> None:
    """Q8: a json:// link an older build saved (plain http) shows refused with its reason; no send
    reaches it, not the test-all, not its own test."""
    store, posts, _rows = env
    _store_links(store, [f"json://chat.example.invalid/{h.CANARY}hook", h.SLACK_URL])
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        listed = client.get(CHAT, headers=cookie_header(sid))
        assert listed.status_code == 200 and h.CANARY not in listed.text
        rows = listed.json()["channels"]
        assert [(c["status"], c["refused_reason"]) for c in rows] == [("refused", "plain_http"), ("ok", None)]
        assert client.post(f"{CHAT}/test", headers=cookie_header(sid)).status_code == 200
        r = client.post(f"{CHAT}/0/test", headers=cookie_header(sid))
        assert r.status_code == 200 and r.json()["status"] == "refused", r.text
    assert [p["urls"] for p in posts] == [[h.SLACK_URL]], "the json:// channel was sent to"


def test_a_stored_pagerduty_channel_is_listed_as_refused_in_the_console(env) -> None:
    store, posts, _rows = env
    _store_links(store, [h.PD_URL])
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        listed = client.get(CHAT, headers=cookie_header(sid))
        (row,) = listed.json()["channels"]
        assert row["status"] == "refused" and row["refused_reason"] == "pagerduty_via_alert_service"
        assert "PagerDuty is sent by the alert service" in row["refused_message"]
        assert h.CANARY not in listed.text
        r = client.post(CHAT, json=h.PD_FORM, headers=cookie_header(sid))
        assert r.status_code == 422 and "pagerduty_via_alert_service" in r.text and h.CANARY not in r.text
    assert posts == []


def test_an_admin_deletes_a_refused_channel_explicitly_and_it_is_audited(env) -> None:
    """Q1: a refused channel is never deleted silently, but a superadmin may delete it, audited."""
    from sidecar.app.mail_engine import chat

    store, posts, rows = env
    _store_links(store, [f"json://chat.example.invalid/{h.CANARY}hook", h.SLACK_URL])
    with TestClient(app_main.app) as client:
        ops = login(client, "ops")[1]
        assert client.delete(f"{CHAT}/0", headers=cookie_header(ops)).status_code == 403
        sid = login(client, "root")[1]
        r = client.delete(f"{CHAT}/0", headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert [c["type"] for c in r.json()["channels"]] == ["slack"] and h.CANARY not in r.text
    import asyncio

    assert asyncio.run(chat.load()) == [h.SLACK_URL]
    removed = [r["details"] for r in rows if r.get("action") == "mail.chat_channel_removed"]
    assert [d["state"] for d in removed] == ["started", "completed"]
    assert removed[0]["index"] == 0
    assert h.CANARY not in json.dumps(rows, default=str)
    assert posts == []
