"""W9-5b Part 1 (CTO Q1): replace a chat channel's link, ``PUT /admin/mail/chat/{index}``.

Design: docs/design/w9-5b-chat-backend.md §1.

- Superadmin only, through ``guarded_admin_change`` (``mail.chat_channel_replaced``): with the trail
  down nothing changes.
- The body is the row's ``id`` plus the add form. An unknown index is 404; a row with another id is
  409; neither changes anything.
- The new link goes through the add path's own functions (``build_url``, ``check_destination``): the
  same refusals as add, no second check. A stored refused row may be replaced.
- Q1: a new link is a new destination: same id, but no last-sent / last-error / last-attempt and names
  back off. The trail has index, id, type, ``names_reset: true`` and the previous type, never the link.

The sidecar's real mail client talks to the real engine app in-process (ASGI); only Apprise, the
channel store and DNS are fakes (the W9-5 harness).
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import main as app_main
from sidecar.tests import w9_5_chat_harness as h
from sidecar.tests.fake_admin_users import cookie_header, login
from sidecar.tests.test_w9_5_routes_audit import env  # noqa: F401 - the W9-5 route fixture

pytest.importorskip("apprise")

CHAT = "/admin/mail/chat"


def _add(client, sid, kind: str):
    r = client.post(CHAT, json=h.FORMS[kind], headers=cookie_header(sid))
    assert r.status_code == 200, r.text
    return r


def _rows(client, sid) -> list[dict]:
    r = client.get(CHAT, headers=cookie_header(sid))
    assert r.status_code == 200, r.text
    return r.json()["channels"]


def _put(client, sid, index: int, body: dict):
    return client.put(f"{CHAT}/{index}", json=body, headers=cookie_header(sid))


def test_the_replace_route_is_on_the_mail_control_router() -> None:
    from sidecar.app.mail.routes import router

    assert ("control", router) in app_main.ROUTER_GROUPS
    assert any(getattr(r, "path", "") == "/admin/mail/chat/{index}" and "PUT" in getattr(r, "methods", ())
               for r in router.routes), "PUT /admin/mail/chat/{index} is not on the mail router"


def test_a_replace_keeps_the_id_and_starts_a_new_destination(env) -> None:  # noqa: F811
    """Q1: same id; status gone; names back off; the new link is stored and is the one sent to."""
    from sidecar.app.mail_engine import chat

    store, posts, _rows_trail = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        _add(client, sid, "slack")
        _add(client, sid, "telegram")
        assert client.post(f"{CHAT}/0/test", headers=cookie_header(sid)).json()["status"] == "sent"
        assert client.put(f"{CHAT}/0/privacy", json={"include_names": True},
                          headers=cookie_header(sid)).status_code == 200
        before = _rows(client, sid)
        assert before[0]["last_sent_at"] and before[0]["include_names"] is True
        cid, other = before[0]["id"], before[1]

        r = _put(client, sid, 0, {"id": cid, **h.FORMS["webhook"]})
        assert r.status_code == 200, r.text
        assert h.CANARY not in r.text
        row = r.json()["channels"][0]
        assert row["id"] == cid and row["type"] == "webhook" and row["status"] == "ok"
        assert row["include_names"] is False
        for field in ("last_attempt_at", "last_sent_at", "last_result", "last_error"):
            assert row[field] is None, (field, row)
        assert r.json()["channels"][1] == other, "the other channel is untouched"
        assert asyncio.run(chat.load()) == [h.WEBHOOK_URL, h.TG_URL]
        assert cid not in (store.docs["chat_channels"].get("status") or {}), "the old link's status was kept"

        posts.clear()
        assert client.post(f"{CHAT}/0/test", headers=cookie_header(sid)).json()["status"] == "sent"
        assert [p["urls"] for p in posts] == [[h.WEBHOOK_URL]], "the test did not go to the new link only"


def test_an_unknown_index_is_404_and_another_id_is_409_and_nothing_changes(env) -> None:  # noqa: F811
    store, posts, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        _add(client, sid, "slack")
        cid = _rows(client, sid)[0]["id"]
        before = copy.deepcopy(store.docs)
        r = _put(client, sid, 3, {"id": cid, **h.FORMS["webhook"]})
        assert r.status_code == 404, r.text
        r = _put(client, sid, 0, {"id": "not-this-row", **h.FORMS["webhook"]})
        assert r.status_code == 409, r.text
        assert h.CANARY not in r.text
    assert store.docs == before
    assert posts == []
    replaced = [r["details"]["state"] for r in rows if r.get("action") == "mail.chat_channel_replaced"]
    assert replaced == ["started", "failed", "started", "failed"], replaced


def test_the_id_is_required(env) -> None:  # noqa: F811
    store, _posts, _rows_trail = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        _add(client, sid, "slack")
        before = copy.deepcopy(store.docs)
        r = _put(client, sid, 0, dict(h.FORMS["webhook"]))
        assert r.status_code == 422 and h.CANARY not in r.text, r.text
    assert store.docs == before


@pytest.mark.parametrize(
    "body,code",
    [
        pytest.param({"url": f"json://10.0.0.5/{h.CANARY}x"}, "plain_http", id="plain-http"),
        pytest.param({"url": f"{h.SLACK_URL}?verify=no"}, "verify_param", id="verify-no"),
        pytest.param({"url": f"{h.SLACK_URL}?verify=yes"}, "verify_param", id="verify-yes"),
        pytest.param(dict(h.PD_FORM), "pagerduty_via_alert_service", id="pagerduty-form"),
        pytest.param({"url": h.PD_URL}, "pagerduty_via_alert_service", id="pagerduty-link"),
        pytest.param({"url": f"msteams://{h.CANARY}a/b/c"}, "legacy_teams", id="legacy-teams"),
        pytest.param({"url": f"mailto://{h.CANARY}@mail.example.test"}, "mail_or_sms", id="mailto"),
        pytest.param({"type": "webhook", "url": f"https://127.0.0.1/{h.CANARY}"}, "address_refused",
                     id="webhook-loopback"),
        pytest.param({"type": "webhook", "url": f"https://169.254.169.254/{h.CANARY}"}, "address_refused",
                     id="webhook-metadata"),
        pytest.param({"type": "webhook", "url": f"https://nowhere.example.invalid/{h.CANARY}"}, "cannot_resolve",
                     id="webhook-cannot-resolve"),
        pytest.param({"type": "slack", "webhook_url": f"https://hooks.slack.com/services/{h.CANARY}"}, "not_valid",
                     id="slack-not-valid"),
    ],
)
def test_every_add_refusal_also_refuses_a_replace(env, body: dict, code: str) -> None:  # noqa: F811
    store, posts, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        _add(client, sid, "slack")
        cid = _rows(client, sid)[0]["id"]
        before = copy.deepcopy(store.docs)
        added = client.post(CHAT, json=body, headers=cookie_header(sid))
        assert added.status_code == 422 and code in added.text, ("the add path does not refuse it", added.text)
        r = _put(client, sid, 0, {"id": cid, **body})
        assert r.status_code == 422, r.text
        assert code in r.text, r.text
        assert h.CANARY not in r.text
    assert store.docs == before, "a refused replace changed the stored channel"
    assert posts == []
    assert h.CANARY not in json.dumps(rows, default=str)


def test_verify_as_a_form_field_is_refused(env) -> None:  # noqa: F811
    """R3: no skip-verification switch in any form; the body model forbids extra fields."""
    store, _posts, _rows_trail = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        _add(client, sid, "slack")
        cid = _rows(client, sid)[0]["id"]
        before = copy.deepcopy(store.docs)
        r = _put(client, sid, 0, {"id": cid, **h.FORMS["webhook"], "verify": "no"})
        assert r.status_code == 422 and h.CANARY not in r.text, r.text
    assert store.docs == before


def test_the_replace_uses_the_add_path_functions(env, monkeypatch) -> None:  # noqa: F811
    """No second check: the replace calls build_url and check_destination, as add does."""
    from sidecar.app.mail_engine import chat

    calls: list[str] = []
    real_build, real_check = chat.build_url, chat.check_destination

    def build(body):
        calls.append("build_url")
        return real_build(body)

    async def check(url):
        calls.append("check_destination")
        return await real_check(url)

    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        _add(client, sid, "slack")
        cid = _rows(client, sid)[0]["id"]
        monkeypatch.setattr(chat, "build_url", build)
        monkeypatch.setattr(chat, "check_destination", check)
        assert _put(client, sid, 0, {"id": cid, **h.FORMS["webhook"]}).status_code == 200
    assert calls == ["build_url", "check_destination"], calls


def test_a_stored_refused_row_may_be_replaced(env) -> None:  # noqa: F811
    from sidecar.app.mail_engine import chat
    from sidecar.app.mail_engine import settings as ms

    store, posts, _rows_trail = env
    store.docs["chat_channels"] = {
        "_id": "chat_channels",
        "urls_enc": ms.encrypt(json.dumps([f"json://chat.example.invalid/{h.CANARY}hook", h.SLACK_URL])),
        "meta": [{"id": "refusedrow01", "type": None, "include_names": False},
                 {"id": "slackrow0002", "type": "slack", "include_names": False}],
        "status": {"refusedrow01": {"last_attempt_at": "2026-12-01T00:00:00+00:00", "last_result": "refused",
                                    "last_error": "plain_http"}},
    }
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert _rows(client, sid)[0]["status"] == "refused"
        r = _put(client, sid, 0, {"id": "refusedrow01", **h.FORMS["webhook"]})
        assert r.status_code == 200, r.text
        row = r.json()["channels"][0]
        assert (row["id"], row["type"], row["status"], row["last_error"]) == ("refusedrow01", "webhook", "ok", None)
    assert asyncio.run(chat.load()) == [h.WEBHOOK_URL, h.SLACK_URL]
    assert posts == []


def test_trail_down_means_a_replace_changes_nothing(env, monkeypatch) -> None:  # noqa: F811
    store, posts, _rows_trail = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        _add(client, sid, "slack")
        cid = _rows(client, sid)[0]["id"]
        before = copy.deepcopy(store.docs)
        monkeypatch.setattr(admin_audit_chain, "record_admin_change",
                            AsyncMock(side_effect=RuntimeError("trail down")))
        r = _put(client, sid, 0, {"id": cid, **h.FORMS["webhook"]})
        assert r.status_code == 503, r.text
    assert store.docs == before
    assert posts == []


def test_only_a_superadmin_may_replace(env) -> None:  # noqa: F811
    store, _posts, _rows_trail = env
    with TestClient(app_main.app) as client:
        root = login(client, "root")[1]
        _add(client, root, "slack")
        cid = _rows(client, root)[0]["id"]
        before = copy.deepcopy(store.docs)
        for user in ("ops", "aud"):
            sid = login(client, user)[1]
            assert _put(client, sid, 0, {"id": cid, **h.FORMS["webhook"]}).status_code == 403, user
    assert store.docs == before


def test_the_trail_row_has_index_id_type_names_reset_and_the_previous_type(env, caplog) -> None:  # noqa: F811
    _store, _posts, rows = env
    caplog.set_level(logging.DEBUG)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        _add(client, sid, "slack")
        cid = _rows(client, sid)[0]["id"]
        r = _put(client, sid, 0, {"id": cid, **h.FORMS["google_chat"]})
        assert r.status_code == 200, r.text
    started, done = [r["details"] for r in rows if r.get("action") == "mail.chat_channel_replaced"]
    assert started["state"] == "started" and started["index"] == 0 and started["id"] == cid
    assert done["state"] == "completed"
    assert (done["index"], done["id"], done["type"], done["previous_type"], done["names_reset"]) == (
        0, cid, "google_chat", "slack", True), done
    seen = json.dumps(rows, default=str)
    assert h.CANARY not in seen, "a link or token in the trail"
    assert "hooks.slack.com" not in seen and "chat.googleapis.com" not in seen, "a link in the trail"
    assert h.CANARY not in caplog.text, "a link or token in the log"
