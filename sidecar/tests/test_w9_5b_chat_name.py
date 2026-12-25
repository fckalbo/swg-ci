"""W9-5b Part 2 (CTO Q2): a clear name per chat channel.

Design: docs/design/w9-5b-chat-backend.md §2.

- ``meta[i].name``: 1-64 printable characters after trimming, no control character, no ``://`` (a
  pasted link is never stored as a name). Each refusal has a named code and never repeats the value.
- Optional on add; changed through ``PUT /admin/mail/chat/{index}``. A rename alone does not re-check
  the link and keeps the status and the names switch.
- ``GET /chat`` returns ``name`` (null for old rows); ``label`` is the server label as before.
- Not secret: the name is in the trail in clear.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging

import pytest
from fastapi.testclient import TestClient

from sidecar.app import main as app_main
from sidecar.tests import w9_5_chat_harness as h
from sidecar.tests.fake_admin_users import cookie_header, login
from sidecar.tests.test_w9_5_routes_audit import env  # noqa: F401 - the W9-5 route fixture

pytest.importorskip("apprise")

CHAT = "/admin/mail/chat"


def _rows(client, sid) -> list[dict]:
    r = client.get(CHAT, headers=cookie_header(sid))
    assert r.status_code == 200, r.text
    return r.json()["channels"]


@pytest.mark.parametrize(
    "value,expected",
    [
        ("SOC on-call", "SOC on-call"),
        ("  Équipe sécurité  ", "Équipe sécurité"),
        ("فريق الأمن", "فريق الأمن"),
        ("x" * 64, "x" * 64),
        ("a", "a"),
    ],
)
def test_check_name_accepts_a_clear_name(value: str, expected: str) -> None:
    from sidecar.app.mail_engine import chat

    assert chat.check_name(value) == expected


@pytest.mark.parametrize(
    "value,code",
    [
        ("", "name_empty"),
        ("   ", "name_empty"),
        ("x" * 65, "name_too_long"),
        ("SOC\non-call", "name_not_printable"),
        ("SOC\ton-call", "name_not_printable"),
        ("SOC\x00", "name_not_printable"),
        ("SOC‮evil", "name_not_printable"),
        (f"https://hooks.slack.com/services/T/B/{h.CANARY}", "name_looks_like_link"),
        (f"my jsons://{h.CANARY}", "name_looks_like_link"),
        (42, "name_not_text"),
        (["SOC"], "name_not_text"),
    ],
)
def test_check_name_refuses_with_a_named_code_and_never_repeats_the_value(value, code: str) -> None:
    from sidecar.app.mail_engine import chat

    with pytest.raises(chat.ChannelRefused) as err:
        chat.check_name(value)
    assert err.value.code == code
    if isinstance(value, str) and value.strip():
        assert value.strip() not in str(err.value)
    assert h.CANARY not in str(err.value)


def test_a_name_is_set_on_add_and_listed_and_the_label_stays(env) -> None:  # noqa: F811
    store, _posts, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(CHAT, json={**h.FORMS["slack"], "name": "  SOC on-call "}, headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert client.post(CHAT, json=h.FORMS["telegram"], headers=cookie_header(sid)).status_code == 200
        listed = _rows(client, sid)
    assert listed[0]["name"] == "SOC on-call"
    assert listed[0]["label"].startswith("slack://") and "SOC" not in listed[0]["label"]
    assert listed[1]["name"] is None
    assert store.docs["chat_channels"]["meta"][0]["name"] == "SOC on-call"
    added = [r["details"] for r in rows if r.get("action") == "mail.chat_channel_added"]
    assert any(d.get("name") == "SOC on-call" for d in added), "the name is not in the trail in clear"


def test_an_old_row_without_a_name_reads_null(env) -> None:  # noqa: F811
    from sidecar.app.mail_engine import settings as ms

    store, _posts, _rows_trail = env
    store.docs["chat_channels"] = {
        "_id": "chat_channels", "urls_enc": ms.encrypt(json.dumps([h.SLACK_URL, h.TG_URL])),
        "meta": [{"id": "oldrow000001", "type": "slack", "include_names": False}],  # out of step: pre-W9-5
    }
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert [c["name"] for c in _rows(client, sid)] == [None, None]
    store.docs["chat_channels"]["meta"] = [{"id": "oldrow000001", "type": "slack", "include_names": False},
                                           {"id": "oldrow000002", "type": "telegram", "include_names": True}]
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert [c["name"] for c in _rows(client, sid)] == [None, None]


@pytest.mark.parametrize(
    "name,code",
    [
        (f"https://hooks.slack.com/services/T/B/{h.CANARY}", "name_looks_like_link"),
        ("x" * 65, "name_too_long"),
        ("bad\nname", "name_not_printable"),
        ("   ", "name_empty"),
    ],
)
def test_a_refused_name_on_add_saves_nothing_and_is_never_echoed_or_audited(env, caplog, name: str,
                                                                            code: str) -> None:  # noqa: F811
    store, posts, rows = env
    caplog.set_level(logging.DEBUG)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(CHAT, json={**h.FORMS["slack"], "name": name}, headers=cookie_header(sid))
        assert r.status_code == 422 and code in r.text, r.text
        assert h.CANARY not in r.text
    assert store.docs == {}
    assert posts == []
    assert h.CANARY not in json.dumps(rows, default=str), "a pasted link reached the trail"
    assert h.CANARY not in caplog.text


def test_a_rename_alone_keeps_the_link_status_and_names_and_does_not_recheck(env) -> None:  # noqa: F811
    from sidecar.app.mail_engine import chat
    from sidecar.app.workers import siem_forwarder

    store, _posts, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.post(CHAT, json={**h.FORMS["webhook"], "name": "Old name"},
                           headers=cookie_header(sid)).status_code == 200
        assert client.post(f"{CHAT}/0/test", headers=cookie_header(sid)).json()["status"] == "sent"
        assert client.put(f"{CHAT}/0/privacy", json={"include_names": True},
                          headers=cookie_header(sid)).status_code == 200
        before = _rows(client, sid)[0]
        urls_before = store.docs["chat_channels"]["urls_enc"]

        checks: list[str] = []

        def no_check(name):
            def _refuse(*_a, **_k):
                checks.append(name)
                raise AssertionError(f"a rename re-checked the link ({name})")
            return _refuse

        with pytest.MonkeyPatch.context() as mp:
            # The save-time checks of a link (the listing's own check_url still labels each row).
            mp.setattr(chat, "build_url", no_check("build_url"))
            mp.setattr(chat, "check_destination", no_check("check_destination"))
            mp.setattr(chat, "_check_host", no_check("_check_host"))
            mp.setattr(siem_forwarder, "_resolve_all", no_check("_resolve_all"))
            r = client.put(f"{CHAT}/0", json={"id": before["id"], "name": "SOC night shift"},
                           headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert checks == []
    after = asyncio.run(chat.public())["channels"][0]
    assert after["name"] == "SOC night shift"
    for field in ("id", "type", "include_names", "last_sent_at", "last_result", "last_attempt_at", "label"):
        assert after[field] == before[field], field
    assert store.docs["chat_channels"]["urls_enc"] == urls_before, "the link was rewritten by a rename"
    (started, done) = [r["details"] for r in rows if r.get("action") == "mail.chat_channel_renamed"]
    assert started["state"] == "started" and started["name"] == "SOC night shift"
    assert (done["index"], done["id"], done["name"], done["previous_name"]) == (
        0, before["id"], "SOC night shift", "Old name"), done
    assert not [r for r in rows if r.get("action") == "mail.chat_channel_replaced"]


def test_a_replace_with_a_name_sets_both_and_without_one_keeps_the_name(env) -> None:  # noqa: F811
    _store, _posts, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.post(CHAT, json={**h.FORMS["slack"], "name": "Chat A"},
                           headers=cookie_header(sid)).status_code == 200
        cid = _rows(client, sid)[0]["id"]
        r = client.put(f"{CHAT}/0", json={"id": cid, **h.FORMS["google_chat"]}, headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert r.json()["channels"][0]["name"] == "Chat A"
        r = client.put(f"{CHAT}/0", json={"id": cid, **h.FORMS["webhook"], "name": "Chat B"},
                       headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        row = r.json()["channels"][0]
    assert (row["name"], row["type"], row["id"]) == ("Chat B", "webhook", cid)
    done = [r["details"] for r in rows if r.get("action") == "mail.chat_channel_replaced"
            and r["details"]["state"] == "completed"]
    assert done[-1]["name"] == "Chat B"


def test_a_refused_rename_changes_nothing(env) -> None:  # noqa: F811
    store, _posts, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.post(CHAT, json={**h.FORMS["slack"], "name": "Chat A"},
                           headers=cookie_header(sid)).status_code == 200
        cid = _rows(client, sid)[0]["id"]
        before = copy.deepcopy(store.docs)
        r = client.put(f"{CHAT}/0", json={"id": cid, "name": f"jsons://evil.example.test/{h.CANARY}"},
                       headers=cookie_header(sid))
        assert r.status_code == 422 and "name_looks_like_link" in r.text and h.CANARY not in r.text, r.text
        r = client.put(f"{CHAT}/0", json={"id": "another-row", "name": "Chat C"}, headers=cookie_header(sid))
        assert r.status_code == 409, r.text
    assert store.docs == before
    assert h.CANARY not in json.dumps(rows, default=str)


def test_a_body_with_nothing_to_change_is_refused(env) -> None:  # noqa: F811
    store, _posts, _rows_trail = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.post(CHAT, json=h.FORMS["slack"], headers=cookie_header(sid)).status_code == 200
        cid = _rows(client, sid)[0]["id"]
        before = copy.deepcopy(store.docs)
        r = client.put(f"{CHAT}/0", json={"id": cid}, headers=cookie_header(sid))
        assert r.status_code == 422 and "nothing_to_change" in r.text, r.text
    assert store.docs == before


def test_a_refused_stored_row_may_be_renamed(env) -> None:  # noqa: F811
    from sidecar.app.mail_engine import settings as ms

    store, posts, _rows_trail = env
    store.docs["chat_channels"] = {
        "_id": "chat_channels", "urls_enc": ms.encrypt(json.dumps([h.PD_URL])),
        "meta": [{"id": "pdrow0000001", "type": None, "include_names": False}],
    }
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.put(f"{CHAT}/0", json={"id": "pdrow0000001", "name": "Old PagerDuty link"},
                       headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        (row,) = r.json()["channels"]
        assert (row["name"], row["status"], row["refused_reason"]) == (
            "Old PagerDuty link", "refused", "pagerduty_via_alert_service")
        assert h.CANARY not in r.text
    assert posts == []
