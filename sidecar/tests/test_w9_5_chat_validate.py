"""W9-5 §1-2: which chat channel links may be saved, kept and sent to.

- A scheme allowlist (Teams Workflows, Telegram, Google Chat, Slack webhook, HTTPS JSON):
  plain http, mail/SMS, local desktop and legacy Teams connector schemes are refused, each with its
  own reason, and the reason never carries the token.
- No ``verify=`` parameter in any form (R3: no skip-verification switch).
- Admin-given hosts (Teams, other webhook) go through the SIEM address check, imported.
- The MongoDB-down copy never holds or sends a refused link, even one written by an older version.
- A stored channel that fails the new check is listed as refused and never sent to.
- The list label never carries a secret.
- PagerDuty is not a console channel (CTO Q2): Alertmanager sends it, so one path and never a
  double page. A stored PagerDuty channel is listed as refused and never sent to.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
import yaml

from sidecar.app import database as database_mod
from sidecar.tests import w9_5_chat_harness as h

apprise = pytest.importorskip("apprise")

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.mail_engine import chat, outbound
    from sidecar.app.workers import siem_forwarder

    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    monkeypatch.setenv("MAIL_ENGINE_TOKEN", "fixture-engine-token")
    monkeypatch.setattr(database_mod, "mongo_collection", None)
    store = h.FakeChatColl()
    monkeypatch.setattr(chat, "_coll", lambda: store)
    monkeypatch.setattr(outbound, "_coll", lambda: None)
    monkeypatch.setattr(siem_forwarder, "_resolve_all", h.fake_resolver())
    return store


# --- refused ----------------------------------------------------------------------------------

REFUSED = [
    pytest.param(f"jsons://{h.WEBHOOK_HOST}/w95/{h.CANARY}x?verify=no", "verify_param", id="jsons-verify-no"),
    pytest.param(f"jsons://{h.WEBHOOK_HOST}/w95/{h.CANARY}x?verify=yes", "verify_param", id="jsons-verify-yes"),
    pytest.param(f"jsons://{h.WEBHOOK_HOST}/w95/{h.CANARY}x?VERIFY=No", "verify_param", id="jsons-verify-case"),
    pytest.param(f"{h.SLACK_URL}?verify=no", "verify_param", id="slack-verify-no"),
    pytest.param(f"{h.TEAMS_URL}?verify=no", "verify_param", id="teams-verify-no"),
    pytest.param(f"json://10.0.0.5/{h.CANARY}x", "plain_http", id="json-rfc1918"),
    pytest.param(f"json://169.254.169.254/latest/{h.CANARY}", "plain_http", id="json-metadata"),
    pytest.param(f"xml://{h.WEBHOOK_HOST}/{h.CANARY}x", "plain_http", id="xml"),
    pytest.param(f"form://{h.WEBHOOK_HOST}/{h.CANARY}x", "plain_http", id="form"),
    pytest.param(f"mailto://alerts:{h.CANARY}pw@mail.example.test", "mail_or_sms", id="mailto"),
    pytest.param(f"mailtos://alerts:{h.CANARY}pw@mail.example.test", "mail_or_sms", id="mailtos"),
    pytest.param(f"msteams://team/{h.CANARY}a/{h.CANARY}b/{h.CANARY}c", "legacy_teams", id="msteams-legacy"),
    pytest.param("windows://", "local_only", id="windows"),
    pytest.param("macosx://", "local_only", id="macosx"),
    pytest.param(f"slack://xoxb-123-456-{h.CANARY}/#general", "slack_bot_mode", id="slack-bot-token"),
    pytest.param(f"discord://{h.CANARY}id/{h.CANARY}token", "scheme_not_allowed", id="other-scheme"),
    pytest.param(f"{h.CANARY}-not-a-link", "not_valid", id="not-a-link"),
]


@pytest.mark.parametrize("url,code", REFUSED)
def test_a_refused_link_is_never_saved_and_names_its_reason(url: str, code: str) -> None:
    from sidecar.app.mail_engine import chat

    with pytest.raises(ValueError) as exc:
        chat.validate([url])
    assert getattr(exc.value, "code", None) == code, (url, exc.value)
    assert str(exc.value), "the refusal says why"
    assert h.CANARY not in str(exc.value), f"the refusal echoed the token: {exc.value}"


@pytest.mark.parametrize("url,code", REFUSED)
def test_the_add_route_refuses_with_422_and_saves_nothing(_engine, url: str, code: str) -> None:
    from fastapi.testclient import TestClient

    from sidecar.app.mail_engine import service

    client = TestClient(service.app)
    r = client.post("/v1/chat", json={"url": url}, headers={"X-SWG-Internal-Token": "fixture-engine-token"})
    assert r.status_code == 422, (r.status_code, r.text)
    assert h.CANARY not in r.text
    assert code in r.text
    assert _engine.docs == {}


@pytest.mark.parametrize(
    "url,code",
    [
        pytest.param(f"jsons://127.0.0.1/{h.CANARY}x", "address_refused", id="loopback"),
        pytest.param(f"jsons://169.254.169.254/latest/{h.CANARY}", "address_refused", id="metadata"),
        pytest.param(f"jsons://[::1]/{h.CANARY}x", "address_refused", id="loopback-v6"),
        pytest.param(f"jsons://rebind.example.test/{h.CANARY}x", "address_refused", id="name-to-link-local"),
        pytest.param(f"jsons://nowhere.example.test/{h.CANARY}x", "cannot_resolve", id="no-answer"),
        pytest.param(f"workflows://evil.example.test:443/wf/{h.CANARY}sig", "address_refused", id="teams-host-loopback"),
    ],
)
def test_an_admin_given_host_goes_through_the_siem_address_check(monkeypatch, url: str, code: str) -> None:
    from sidecar.app.mail_engine import chat
    from sidecar.app.workers import siem_forwarder

    table = {**h.PUBLIC_DNS, "rebind.example.test": ["169.254.10.1"], "evil.example.test": ["127.0.0.2"]}
    monkeypatch.setattr(siem_forwarder, "_resolve_all", h.fake_resolver(table))
    with pytest.raises(ValueError) as exc:
        asyncio.run(chat.add(url, actor="root"))
    assert getattr(exc.value, "code", None) == code, exc.value
    assert h.CANARY not in str(exc.value)


def test_the_address_check_is_the_siem_one_imported_not_copied() -> None:
    src = (ROOT / "sidecar/app/mail_engine/chat.py").read_text(encoding="utf-8")
    assert "siem_forwarder" in src and "_refused_reason" in src and "_resolve_all" in src
    assert "_METADATA_ADDRS" not in src and "is_link_local" not in src, "copy of the SIEM check"


def test_rfc1918_stays_allowed_as_for_siem(monkeypatch) -> None:
    from sidecar.app.mail_engine import chat
    from sidecar.app.workers import siem_forwarder

    monkeypatch.setattr(siem_forwarder, "_resolve_all", h.fake_resolver({"chat.corp.example": ["10.20.0.5"]}))
    out = asyncio.run(chat.add(f"jsons://chat.corp.example/{h.CANARY}x", actor="root"))
    assert [c["type"] for c in out["channels"]] == ["webhook"]


# --- allowed ----------------------------------------------------------------------------------


@pytest.mark.parametrize("url", [h.TEAMS_URL, h.TG_URL, h.GCHAT_URL, h.SLACK_URL, h.WEBHOOK_URL])
def test_each_allowed_scheme_passes_the_static_check(url: str) -> None:
    from sidecar.app.mail_engine import chat

    assert chat.validate([url]) == [url]


@pytest.mark.parametrize("kind", sorted(h.FORMS))
def test_each_type_form_builds_its_link_on_the_server(_engine, kind: str) -> None:
    from sidecar.app.mail_engine import chat

    out = asyncio.run(chat.add_channel(dict(h.FORMS[kind]), actor="root"))
    (row,) = out["channels"]
    assert row["type"] == kind and row["status"] == "ok" and row["include_names"] is False
    assert h.CANARY not in json.dumps(out), f"{kind}: secret in the list answer"
    (stored,) = asyncio.run(chat.load())
    assert chat.check_url(stored) == kind
    assert "verify=" not in stored


@pytest.mark.parametrize(
    "form,code",
    [
        ({"type": "slack", "webhook_url": f"http://hooks.slack.com/services/T0/B0/{h.CANARY}"}, "not_valid"),
        ({"type": "slack", "webhook_url": h.GCHAT_HOOK}, "not_valid"),
        ({"type": "telegram", "bot_token": f"{h.CANARY}", "chat_id": h.TG_CHAT}, "not_valid"),
        ({"type": "telegram", "bot_token": h.TG_TOKEN, "chat_id": "x/../y"}, "not_valid"),
        (h.PD_FORM, "pagerduty_via_alert_service"),
        ({"type": "pagerduty", "routing_key": f"{h.CANARY}/@x", "region": "us"}, "pagerduty_via_alert_service"),
        ({"type": "webhook", "url": f"http://{h.WEBHOOK_HOST}/{h.CANARY}"}, "plain_http"),
        ({"type": "webhook", "url": f"https://{h.WEBHOOK_HOST}/{h.CANARY}?verify=no"}, "verify_param"),
        ({"type": "teams", "webhook_url": f"msteams://team/{h.CANARY}a/b/c"}, "not_valid"),
        (
            {"type": "teams", "webhook_url": (
                "https://default0.ab.environment.api.powerplatform.com/powerautomate/automations/direct/"
                f"workflows/0a1b/triggers/manual/paths/invoke?api-version=1&sig={h.CANARY}")},
            "not_valid",
        ),
        ({"type": "sms", "url": "x"}, "scheme_not_allowed"),
    ],
)
def test_a_bad_form_is_refused_with_its_reason(_engine, form: dict, code: str) -> None:
    from sidecar.app.mail_engine import chat

    with pytest.raises(ValueError) as exc:
        asyncio.run(chat.add_channel(form, actor="root"))
    assert getattr(exc.value, "code", None) == code, exc.value
    assert h.CANARY not in str(exc.value)
    assert _engine.docs == {}


def test_a_newer_teams_powerplatform_link_is_refused_with_a_clear_reason(_engine) -> None:
    """CTO Q3: Apprise 1.9.3 does not parse it; refused, and the reason says this form is not supported."""
    from sidecar.app.mail_engine import chat

    link = ("https://default0.ab.environment.api.powerplatform.com/powerautomate/automations/direct/"
            f"workflows/0a1b/triggers/manual/paths/invoke?api-version=1&sig={h.CANARY}")
    with pytest.raises(ValueError) as exc:
        asyncio.run(chat.add_channel({"type": "teams", "webhook_url": link}, actor="root"))
    assert "Teams link form is not supported yet" in str(exc.value)
    assert h.CANARY not in str(exc.value) and _engine.docs == {}


def test_a_verify_field_in_a_form_is_refused(_engine) -> None:
    from sidecar.app.mail_engine import chat

    with pytest.raises(ValueError) as exc:
        asyncio.run(chat.add_channel({**h.FORMS["slack"], "verify": False}, actor="root"))
    assert getattr(exc.value, "code", None) == "verify_param"
    assert _engine.docs == {}


# --- the MongoDB-down copy -------------------------------------------------------------------


def test_the_copy_never_holds_a_refused_link() -> None:
    from sidecar.app.mail_engine import direct_alerts

    from sidecar.app.mail_engine import settings as ms

    direct_alerts.remember_channels([h.SLACK_URL, f"json://10.0.0.5/{h.CANARY}x", "msteams://t/a/b/c"])
    assert direct_alerts.cached_channels() == [h.SLACK_URL]
    stored = ms.decrypt(direct_alerts._cache_path().read_text(encoding="ascii").strip())
    assert "json://" not in stored and "msteams://" not in stored and "10.0.0.5" not in stored


def test_a_copy_of_refused_links_only_is_a_failure_not_no_channels(monkeypatch) -> None:
    """The copy keeps how many links were refused, so MongoDBDown is not answered 'no channels'."""
    from sidecar.app.mail_engine import direct_alerts

    posts = h.install_recorder(monkeypatch)
    direct_alerts.remember_channels([f"json://10.0.0.5/{h.CANARY}x"])
    assert direct_alerts.cached_channels() == []
    payload = {"alerts": [{"status": "firing", "labels": {"alertname": "MongoDBDown", "severity": "critical",
                                                         "delivery": "direct"},
                           "annotations": {"summary": "Database (MongoDB) not answering"}}]}
    code, out = asyncio.run(direct_alerts.deliver(payload))
    assert posts == [] and code == 503 and out["status"] == "channels_refused", out
    direct_alerts.remember_channels([])
    assert asyncio.run(direct_alerts.deliver(payload)) == (200, {"status": "no_channels", "posted": 0})


def test_a_copy_written_by_an_older_version_is_checked_when_read() -> None:
    from sidecar.app.mail_engine import direct_alerts
    from sidecar.app.mail_engine import settings as ms

    path = direct_alerts._cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(ms.encrypt(json.dumps([f"json://10.0.0.5/{h.CANARY}x", h.SLACK_URL])), encoding="ascii")
    assert direct_alerts.cached_channels() == [h.SLACK_URL]


def test_the_copy_from_load_holds_only_checked_links(_engine) -> None:
    from sidecar.app.mail_engine import chat, direct_alerts
    from sidecar.app.mail_engine import settings as ms

    _engine.docs["chat_channels"] = {
        "_id": "chat_channels",
        "urls_enc": ms.encrypt(json.dumps([f"json://10.0.0.5/{h.CANARY}x", h.SLACK_URL])),
    }
    asyncio.run(chat.load())
    assert direct_alerts.cached_channels() == [h.SLACK_URL]


def test_the_mongodb_down_path_never_posts_a_refused_link(monkeypatch) -> None:
    from sidecar.app.mail_engine import direct_alerts
    from sidecar.app.mail_engine import settings as ms

    posts = h.install_recorder(monkeypatch)
    path = direct_alerts._cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(ms.encrypt(json.dumps([f"json://10.0.0.5/{h.CANARY}x"])), encoding="ascii")
    payload = {"alerts": [{"status": "firing", "labels": {"alertname": "MongoDBDown", "severity": "critical",
                                                         "delivery": "direct"},
                           "annotations": {"summary": "Database (MongoDB) not answering"}}]}
    code, out = asyncio.run(direct_alerts.deliver(payload))
    assert posts == []
    assert code == 503 and out["status"] == "channels_refused", out


# --- a stored channel that fails the new check ---------------------------------------------


def test_a_stored_refused_channel_is_listed_and_never_sent_to(_engine, monkeypatch) -> None:
    from sidecar.app.mail_engine import chat
    from sidecar.app.mail_engine import settings as ms

    posts = h.install_recorder(monkeypatch)
    bad = f"json://10.0.0.5/{h.CANARY}x"
    _engine.docs["chat_channels"] = {"_id": "chat_channels", "urls_enc": ms.encrypt(json.dumps([bad, h.SLACK_URL]))}
    listed = asyncio.run(chat.public())["channels"]
    assert [c["status"] for c in listed] == ["refused", "ok"]
    assert listed[0]["refused_reason"] == "plain_http"
    assert h.CANARY not in json.dumps(listed)

    out = asyncio.run(chat.notify(title="[Amastan · System] Disk almost full", body="b", severity="warning"))
    assert [p["urls"] for p in posts] == [[h.SLACK_URL]]
    assert out["status"] == "sent" and out.get("refused") == 1, out
    assert asyncio.run(chat.load())[0] == bad, "never deleted silently"

    test = asyncio.run(chat.test_channel(0))
    assert test["status"] == "refused" and test["reason"] == "plain_http"
    assert len(posts) == 1


def test_pagerduty_is_not_a_console_channel_type() -> None:
    from sidecar.app.mail_engine import chat

    assert "pagerduty" not in chat.TYPES
    with pytest.raises(ValueError) as exc:
        chat.check_url(h.PD_URL)
    assert exc.value.code == "pagerduty_via_alert_service"
    assert "PagerDuty is sent by the alert service" in str(exc.value)
    assert h.CANARY not in str(exc.value)


def test_a_stored_pagerduty_channel_is_listed_as_refused_and_never_sent_to(_engine, monkeypatch) -> None:
    from sidecar.app.mail_engine import chat, direct_alerts
    from sidecar.app.mail_engine import settings as ms

    posts = h.install_recorder(monkeypatch)
    _engine.docs["chat_channels"] = {"_id": "chat_channels",
                                     "urls_enc": ms.encrypt(json.dumps([h.PD_URL, h.SLACK_URL]))}
    listed = asyncio.run(chat.public())["channels"]
    assert [c["status"] for c in listed] == ["refused", "ok"]
    assert listed[0]["refused_reason"] == "pagerduty_via_alert_service"
    assert "PagerDuty is sent by the alert service" in listed[0]["refused_message"]
    assert h.CANARY not in json.dumps(listed)

    out = asyncio.run(chat.notify(title="[Amastan · System] Disk almost full", body="b", severity="critical"))
    assert [p["urls"] for p in posts] == [[h.SLACK_URL]] and out.get("refused") == 1, out
    assert direct_alerts.cached_channels() == [h.SLACK_URL], "the MongoDB-down copy never holds it"
    assert asyncio.run(chat.test_channel(0))["reason"] == "pagerduty_via_alert_service"
    assert len(posts) == 1
    assert asyncio.run(chat.load())[0] == h.PD_URL, "never deleted silently"


def test_every_channel_refused_is_a_failure_not_silence(_engine, monkeypatch) -> None:
    from sidecar.app.mail_engine import chat
    from sidecar.app.mail_engine import settings as ms

    posts = h.install_recorder(monkeypatch)
    _engine.docs["chat_channels"] = {"_id": "chat_channels",
                                     "urls_enc": ms.encrypt(json.dumps([f"json://10.0.0.5/{h.CANARY}x"]))}
    out = asyncio.run(chat.notify(title="t", body="b", severity="critical"))
    assert posts == [] and out["status"] == "failed" and out["reason"] == "channels_refused"


def test_the_send_checks_again_right_before_apprise(monkeypatch) -> None:
    """Defence in depth: the last function before Apprise drops a refused link itself."""
    from sidecar.app.mail_engine import chat

    posts = h.install_recorder(monkeypatch)
    ok = chat._notify_sync([f"jsons://{h.WEBHOOK_HOST}/x?verify=no", h.SLACK_URL], "t", "b", "info")
    assert ok is True and [p["urls"] for p in posts] == [[h.SLACK_URL]]
    assert chat._notify_sync([f"json://10.0.0.5/{h.CANARY}x"], "t", "b", "info") is False
    assert len(posts) == 1


# --- labels ---------------------------------------------------------------------------------


@pytest.mark.parametrize("url", [h.TEAMS_URL, h.TG_URL, h.GCHAT_URL, h.SLACK_URL, h.PD_URL, h.WEBHOOK_URL,
                                 f"mailto://alerts:{h.CANARY}pw@mail.example.test",
                                 f"discord://{h.CANARY}id/{h.CANARY}token"])
def test_the_label_never_carries_a_secret(url: str) -> None:
    from sidecar.app.mail_engine import chat

    label = chat.label(url)
    assert label and h.CANARY not in label, label


def test_the_mail_engine_runs_without_a_proxy_variable() -> None:
    """Apprise posts with requests, which follows HTTP(S)_PROXY: the engine has none (§1.4)."""
    class _Loader(yaml.SafeLoader):
        pass

    _Loader.add_multi_constructor("!", lambda loader, _s, node: loader.construct_mapping(node, deep=True)
                                  if isinstance(node, yaml.MappingNode) else loader.construct_scalar(node)
                                  if isinstance(node, yaml.ScalarNode) else loader.construct_sequence(node, deep=True))
    doc = yaml.load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"), Loader=_Loader)
    env = doc["services"]["mail-engine"].get("environment") or []
    names = {str(e).split("=", 1)[0].upper() for e in env} if isinstance(env, list) else {k.upper() for k in env}
    assert not names & {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}, names
