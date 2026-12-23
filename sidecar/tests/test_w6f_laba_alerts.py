"""W6F-LABA-ALERTS: every outage the admin should know about raises an alert (Lab A, 2026-12-20).

- LABA-02: a 4-minute MongoDB outage (S42) and a 3-minute Keycloak outage (S43) raised nothing. The
  Mongo rules read a metric no layout produces, there was no Keycloak rule, and the bell and the
  chat/email dispatch live in MongoDB. The sidecar now probes both every 15 s
  (``amastan_dependency_up``); MongoDBDown goes from Alertmanager straight to the mail engine, which
  posts to the chat channels from its own encrypted copy of the channel list (no database needed).
- LABA-16: /var/log at 100 % raised nothing; the disk rules watched "/" only and their hints were
  wrong.
- LABA-13: after a clock step back Prometheus stored nothing and an absent() rule fired falsely.
  Prometheus now accepts readings stamped behind its newest one (out-of-order window), alerts that
  compare readings over time are held by Alertmanager while readings stamped ahead of the clock
  are in their window, and the inbox neither opens nor clears an alert Alertmanager holds.
- LABA-15: Health "ready since" never moved; a power loss raised no alert (ApplianceRestarted).
- LABA-07: Health ``models_state`` said "ready" while Triton was stopped.
- LABA-18: the Grafana row said "off on lite" on a Community box.

The rules themselves are proven by promtool (tests/prometheus/alert-rules-w6f-*.test.yml, run by
tests/scripts/test_alert_rules_promtool_live.py); the Alertmanager files by amtool
(tests/scripts/test_w6f_alertmanager_amtool_live.py).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import yaml
from prometheus_client import REGISTRY
from pymongo.errors import ServerSelectionTimeoutError

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity
from sidecar.app.modules import registry_loader
from sidecar.app.notifications import inbox
from sidecar.app.notifications.preferences import category_for
from sidecar.tests.test_notifications_inbox import FakeColl

ROOT = Path(__file__).resolve().parents[2]
PROM = ROOT / "monitoring" / "prometheus"
AM = ROOT / "monitoring" / "alertmanager"
RULES = PROM / "alert-rules.yml"
FRAGMENT_NAME = "alert-rules-w6f-outage.yml"
FRAGMENT = PROM / FRAGMENT_NAME
NEW_ALERTS = ("MongoDBDown", "KeycloakDown", "ApplianceRestarted", "ApplianceClockSetBack", "MonitoringNotRecording")
AM_FILES = (AM / "alertmanager.yml", AM / "alertmanager.slack.yml.tpl", AM / "alertmanager.webhook.yml.tpl")
CLOCK_ALERT = "ApplianceClockSetBack"


class _ComposeLoader(yaml.SafeLoader):
    """Compose files use ``!override`` / ``!reset``: read the node under the tag."""


def _tagged(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _tagged)


def _rules(path: Path) -> dict[str, dict]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {r["alert"]: r for g in doc.get("groups") or [] for r in g.get("rules") or [] if "alert" in r}


def _fragment_rules() -> dict[str, dict]:
    assert FRAGMENT.is_file(), f"missing {FRAGMENT.relative_to(ROOT)}"
    return _rules(FRAGMENT)


def _compose_files() -> list[Path]:
    files = sorted(ROOT.glob("docker-compose*.yml")) + sorted((ROOT / "compose").rglob("*.yml"))
    return [p for p in files if "archive" not in p.parts]


# --- wiring -----------------------------------------------------------------------------------


def test_outage_rules_load_where_their_readings_are_scraped_and_every_mount_carries_them() -> None:
    rules = _fragment_rules()
    assert set(NEW_ALERTS) <= set(rules), sorted(rules)
    for name in ("prometheus-standard.yml", "prometheus-ha.yml"):
        cfg = yaml.safe_load((PROM / name).read_text(encoding="utf-8"))
        assert f"/etc/prometheus/{FRAGMENT_NAME}" in (cfg.get("rule_files") or []), name
        jobs = {j.get("job_name") for j in cfg.get("scrape_configs") or []}
        # MongoDBDown/KeycloakDown read the sidecar, ApplianceRestarted node-exporter, the clock rule
        # Prometheus itself.
        assert {"sidecar", "node-exporter", "prometheus"} <= jobs, (name, sorted(jobs))
    checked, missing = 0, []
    for path in _compose_files():
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}
        for svc_name, svc in (doc.get("services") or {}).items():
            vols = [str(v) for v in (svc or {}).get("volumes") or []]
            if not any(re.search(r"prometheus-(ha|standard)\.yml:/etc/prometheus/prometheus\.yml", v) for v in vols):
                continue
            checked += 1
            if not any(v.startswith(f"./monitoring/prometheus/{FRAGMENT_NAME}:/etc/prometheus/{FRAGMENT_NAME}") for v in vols):
                missing.append(f"{path.relative_to(ROOT)} service {svc_name}")
    assert checked >= 2, "expected the HA (docker-compose.yml) and standard (compose/layout/standard.yml) mounts"
    assert not missing, "\n".join(missing)


def _seconds(text: str) -> int:
    total = 0
    for n, unit in re.findall(r"(\d+)([smhd])", str(text)):
        total += int(n) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return total


@pytest.mark.parametrize("name", ["prometheus-standard.yml", "prometheus-ha.yml", "prometheus.yml"])
def test_prometheus_keeps_readings_taken_after_the_clock_is_set_back(name: str) -> None:
    """LABA-13: without an out-of-order window every reading older than the newest one stored (all of
    them for 20 minutes after a 20-minute step back) is refused: no data, no alert."""
    cfg = yaml.safe_load((PROM / name).read_text(encoding="utf-8"))
    window = ((cfg.get("storage") or {}).get("tsdb") or {}).get("out_of_order_time_window")
    assert window, f"{name}: storage.tsdb.out_of_order_time_window is not set"
    assert _seconds(window) >= 2 * 3600, window


# --- guidance and categories --------------------------------------------------------------------


def test_each_new_alert_has_plain_guidance_and_is_a_system_notification() -> None:
    rules = _fragment_rules()
    for name in NEW_ALERTS:
        assert name in inbox.GUIDANCE, f"{name} has no inbox guidance"
        title, todo = inbox.GUIDANCE[name]
        assert title and todo
        words = f"{title} {todo}".lower()
        for jargon in ("absent(", "tsdb", "exporter", "scrape", "promql", "gauge"):
            assert jargon not in words, (name, jargon)
        assert category_for(name, rules[name]["labels"]["severity"]) == "system", name


def test_only_mongodb_down_bypasses_the_database_path() -> None:
    """The direct path exists because the bell and dispatch need MongoDB. Anything else sent both ways
    would post twice."""
    rules = _fragment_rules()
    direct = sorted(n for n, r in {**_rules(RULES), **rules}.items() if (r.get("labels") or {}).get("delivery") == "direct")
    assert direct == ["MongoDBDown"], direct


# --- LABA-16: disks ---------------------------------------------------------------------------


def test_disk_rules_watch_every_real_filesystem_and_name_it() -> None:
    rules = _rules(RULES)
    for name in ("HostDiskSpaceLow", "HostDiskSpaceCritical", "HostDiskWillFillIn6h"):
        expr = rules[name]["expr"]
        assert 'mountpoint="/"' not in expr, f"{name} still watches / only"
        assert "tmpfs" in expr and "overlay" in expr, name
        assert "{{ $labels.mountpoint }}" in rules[name]["annotations"]["summary"], name
        # Round 2 (review P3): the EFI system partition (vfat, /boot/efi) is firmware's, not ours;
        # /boot stays watched (kernels pile up there).
        for selector in re.findall(r"\{([^{}]*)\}", expr):
            fstypes = re.search(r'fstype!~"([^"]*)"', selector)
            assert fstypes and "vfat" in fstypes.group(1).split("|"), f"{name}: vfat (EFI system partition) not excluded"
            mounts = re.search(r'mountpoint!~"([^"]*)"', selector)
            assert mounts and re.fullmatch(mounts.group(1), "/boot/efi"), f"{name}: /boot/efi not excluded"
            assert not re.fullmatch(mounts.group(1), "/boot"), f"{name}: /boot must stay watched"


def test_disk_hints_match_the_thresholds_and_keep_the_evidence() -> None:
    rules = _rules(RULES)
    crit_pct = re.search(r">\s*(\d+)\s*$", rules["HostDiskSpaceCritical"]["expr"].strip()).group(1)
    low_pct = re.search(r">\s*(\d+)\s*$", rules["HostDiskSpaceLow"]["expr"].strip()).group(1)
    low_title, low_todo = inbox.GUIDANCE["HostDiskSpaceLow"]
    assert f"{low_pct} %" in low_title
    assert f"{crit_pct} %" in low_todo, "the warning must name the level at which the critical alert comes"
    for text in (low_todo, rules["HostDiskSpaceLow"]["annotations"]["description"]):
        assert "95" not in text, text
    _crit_title, crit_todo = inbox.GUIDANCE["HostDiskSpaceCritical"]
    assert "MongoDB stops at 100 %" not in crit_todo
    for mount in ("/var/log", "/var/lib/docker"):
        assert mount in crit_todo, f"the critical hint must say what {mount} holds"
    # What to clear never includes the audit evidence.
    for evidence in ("/var/log/audit", "/var/log/ai-swg"):
        assert evidence in crit_todo, f"the critical hint must say to keep {evidence}"
    # Round 2 (review P3): /boot has its own hint, in the bell and in the alert itself.
    for text in (low_todo, crit_todo):
        assert "/boot" in text and "remove old kernels" in text.lower(), text
    for name in ("HostDiskSpaceLow", "HostDiskSpaceCritical"):
        desc = rules[name]["annotations"]["description"]
        assert '{{ if eq $labels.mountpoint "/boot" }}' in desc and "remove old kernels" in desc.lower(), desc


# --- LABA-13: what Alertmanager holds ------------------------------------------------------------


_MATCHER = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!~|!=|=)\s*"?(.*?)"?\s*$')


def _load_am(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    text = text.replace("${SLACK_WEBHOOK_URL}", "https://hooks.example.invalid/x")
    text = text.replace("${ALERT_WEBHOOK_URL}", "http://sink.example.invalid/hook")
    return yaml.safe_load(text)


def _matchers(items) -> list[tuple[str, str, str]]:
    out = []
    for item in items or []:
        m = _MATCHER.match(str(item))
        assert m, item
        out.append(m.groups())
    return out


def _range_rules() -> set[str]:
    """Alerts whose expression reads a range of readings: they compare readings over time."""
    names: set[str] = set()
    for path in sorted(PROM.glob("alert-rules*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        for group in doc.get("groups") or []:
            for rule in group.get("rules") or []:
                if "alert" in rule and re.search(r"\[\d+[smhd]", str(rule["expr"])):
                    names.add(rule["alert"])
    names.discard(CLOCK_ALERT)
    return names


# Round 2 (review P2): a clock step must never buy quiet time on a security alert, even one whose
# expression reads a range. By what they report (alert names in alert-rules*.yml and future ones):
SECURITY_CLASS = {
    "certificate renewal and expiry": r"Cert",
    "scan fail-open": r"FailOpen",
    "tamper": r"Tamper",
    "licence": r"Licen[cs]e",
    "auth": r"Auth|Keycloak|SignIn|Login|Sso|SSO|Password",
    "DLP": r"Dlp|DLP",
}
_SECURITY = re.compile("|".join(f"(?:{p})" for p in SECURITY_CLASS.values()))


def _alert_names() -> set[str]:
    return {n for path in sorted(PROM.glob("alert-rules*.yml")) for n in _rules(path)}


@pytest.mark.parametrize("path", AM_FILES, ids=lambda p: p.name)
def test_a_clock_set_back_holds_only_the_comparisons_it_makes_false_never_a_security_alert(path: Path) -> None:
    cfg = _load_am(path)
    holds = [
        r for r in cfg.get("inhibit_rules") or []
        if ("alertname", "=", CLOCK_ALERT) in _matchers(r.get("source_matchers"))
    ]
    assert len(holds) == 1, f"{path.name}: one inhibit rule with source alertname={CLOCK_ALERT}"
    hold = holds[0]
    assert not hold.get("equal"), "the hold is appliance-wide"
    targets = _matchers(hold.get("target_matchers"))
    assert len(targets) == 1 and targets[0][:2] == ("alertname", "=~"), targets
    raw = targets[0][2]
    # A plain list of names, so what is held can be checked name by name (a pattern could hide one).
    assert re.fullmatch(r"[A-Za-z0-9]+(\|[A-Za-z0-9]+)*", raw), f"{path.name}: held list is not a plain list: {raw}"
    held = set(raw.split("|"))
    names = _alert_names()
    assert held <= names, f"{path.name}: held names that are no alert: {sorted(held - names)}"
    security = {n for n in names if _SECURITY.search(n)}
    # The classes above do catch today's security alerts (renewal, expiry, scan fail-open).
    assert {"CertRenewalFailing", "ScanFailOpenSurge", "CertificateExpiryCritical", "CACertificateExpiryWarning"} <= security
    held_security = sorted(n for n in held if _SECURITY.search(n))
    assert not held_security, f"{path.name}: security alerts held after a clock step back: {held_security}"
    # Every rate / reset / predict comparison a clock step makes fire falsely is still held.
    must_hold = _range_rules() - security
    assert {"EnvoyRestarted", "ApplianceRestarted", "HighBlockRate", "HostDiskWillFillIn6h"} <= must_hold
    assert not sorted(must_hold - held), f"{path.name}: not held after a clock step back: {sorted(must_hold - held)}"
    assert not sorted(held - must_hold), f"{path.name}: held but not a comparison over time: {sorted(held - must_hold)}"
    for now_state in ("MongoDBDown", "KeycloakDown", "EnvoyDown", "HostDiskSpaceCritical", "MonitoringNotRecording", CLOCK_ALERT):
        assert now_state not in held, f"{now_state} reports the present and must never be held"


@pytest.mark.asyncio
async def test_an_alert_alertmanager_holds_neither_opens_nor_clears_a_bell_row(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = FakeColl()
    monkeypatch.setattr(inbox, "_coll", lambda: coll)
    await inbox.upsert_firing("am:real", source="alertmanager", name="HighBlockRate", severity="warning")
    held = {"state": "suppressed", "inhibitedBy": ["clockfp"], "silencedBy": []}
    alerts = [
        {"fingerprint": "real", "labels": {"alertname": "HighBlockRate", "severity": "warning"}, "status": held},
        {"fingerprint": "false", "labels": {"alertname": "EnvoyRestarted", "severity": "critical"}, "status": held},
        {"fingerprint": "clockfp", "labels": {"alertname": CLOCK_ALERT, "severity": "warning"},
         "status": {"state": "active", "inhibitedBy": [], "silencedBy": []}},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=alerts)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await inbox.sync_alertmanager(client, "http://am")
    assert coll.docs["am:real"]["state"] == "open", "a real problem must not be cleared while the hold lasts"
    assert "am:false" not in coll.docs, "a held (possibly false) alert must not open a bell row"
    assert coll.docs["am:clockfp"]["state"] == "open"


# --- LABA-02: the dependency probe ---------------------------------------------------------------


def _gauge(name: str, labels: dict[str, str] | None = None) -> float | None:
    return REGISTRY.get_sample_value(name, labels or {})


@pytest.mark.asyncio
async def test_the_sidecar_reports_mongodb_down_and_back(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import dependency_probe as dp

    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    down = MagicMock(admin=MagicMock(command=AsyncMock(side_effect=ServerSelectionTimeoutError("down"))))
    monkeypatch.setattr(database_mod, "mongo_client", down)
    assert (await dp.probe_once())["mongodb"] == 0
    assert _gauge("amastan_dependency_up", {"dependency": "mongodb"}) == 0
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock(return_value={"ok": 1}))))
    assert (await dp.probe_once())["mongodb"] == 1
    assert _gauge("amastan_dependency_up", {"dependency": "mongodb"}) == 1
    # A client that was never created cannot prove MongoDB answers: down, not unknown.
    monkeypatch.setattr(database_mod, "mongo_client", None)
    assert (await dp.probe_once())["mongodb"] == 0


@pytest.mark.asyncio
async def test_a_hanging_mongodb_counts_as_down(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import dependency_probe as dp

    async def _hang(*_a, **_k):
        await asyncio.sleep(5)

    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    monkeypatch.setattr(dp, "PROBE_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=_hang)))
    assert (await dp.probe_once())["mongodb"] == 0


@pytest.mark.asyncio
async def test_keycloak_follows_the_health_row_and_the_sso_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import dependency_probe as dp

    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock(return_value={"ok": 1}))))
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    row = AsyncMock(return_value={"id": "keycloak", "status": "unhealthy"})
    monkeypatch.setattr(metrics_mod, "_keycloak_health_row", row)
    assert (await dp.probe_once())["keycloak"] == 0
    assert _gauge("amastan_dependency_up", {"dependency": "keycloak"}) == 0
    assert _gauge("amastan_sso_enabled") == 1
    row.return_value = {"id": "keycloak", "status": "healthy"}
    assert (await dp.probe_once())["keycloak"] == 1
    assert _gauge("amastan_dependency_up", {"dependency": "keycloak"}) == 1
    # Starting (first 3 minutes of the services): no verdict is written either way.
    row.return_value = {"id": "keycloak", "status": "starting"}
    assert (await dp.probe_once())["keycloak"] is None
    assert _gauge("amastan_dependency_up", {"dependency": "keycloak"}) == 1
    # Single sign-on off: no Keycloak exists, nothing is probed.
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    row.reset_mock()
    assert (await dp.probe_once())["keycloak"] is None
    row.assert_not_called()
    assert _gauge("amastan_sso_enabled") == 0


def test_the_sidecar_starts_the_probe_with_its_other_background_loops() -> None:
    main = (ROOT / "sidecar/app/main.py").read_text(encoding="utf-8")
    assert re.search(r"create_tracked_task\(\s*dependency_probe_loop\(\)", main), "the probe loop is not started"


# --- LABA-02: the path that does not need MongoDB --------------------------------------------------


@pytest.mark.parametrize("path", AM_FILES, ids=lambda p: p.name)
def test_alertmanager_sends_direct_alerts_to_the_mail_engine_in_every_mode(path: Path) -> None:
    cfg = _load_am(path)
    routes = (cfg.get("route") or {}).get("routes") or []
    assert routes, f"{path.name}: no child route"
    first = routes[0]
    assert _matchers(first.get("matchers")) == [("delivery", "=", "direct")], first
    assert first.get("continue") is True, "the other receivers (Slack, webhook) must still get the alert"
    receivers = {r["name"]: r for r in cfg.get("receivers") or []}
    hooks = receivers[first["receiver"]].get("webhook_configs") or []
    assert len(hooks) == 1, hooks
    hook = hooks[0]
    assert hook.get("url") == "http://mail-engine:8000/v1/alertmanager"
    assert hook.get("send_resolved") is True
    auth = (hook.get("http_config") or {}).get("authorization") or {}
    assert auth.get("credentials_file") == "/etc/alertmanager/mail-engine.token"
    assert "credentials" not in auth, "the token never sits in the config file"


def test_alertmanager_gets_the_mail_engine_token_as_a_private_file_not_an_environment_variable(tmp_path: Path) -> None:
    script = (ROOT / "scripts/render-alertmanager-config.sh").read_text(encoding="utf-8")
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "alertmanager.yml").write_text((AM / "alertmanager.yml").read_text(encoding="utf-8"), encoding="utf-8")
    env_out = tmp_path / "env.out"
    stub = tmp_path / "alertmanager-stub"
    stub.write_text('#!/bin/sh\nenv > "$STUB_ENV_OUT"\n', encoding="utf-8")
    stub.chmod(0o755)
    runnable = tmp_path / "render.sh"
    runnable.write_text(script.replace("/etc/alertmanager", str(etc)).replace("/bin/alertmanager", str(stub)), encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "STUB_ENV_OUT": str(env_out), "MAIL_ENGINE_TOKEN": "fixture-token-w6f"}
    r = subprocess.run(["sh", str(runnable)], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    token = etc / "mail-engine.token"
    assert token.read_text(encoding="utf-8").strip() == "fixture-token-w6f"
    assert stat.S_IMODE(token.stat().st_mode) == 0o600
    assert "MAIL_ENGINE_TOKEN" not in env_out.read_text(encoding="utf-8"), "Alertmanager must not run with the token in its environment"


def test_compose_hands_alertmanager_the_mail_engine_token_only() -> None:
    doc = yaml.load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"), Loader=_ComposeLoader)
    am = doc["services"]["alertmanager"]
    assert "MAIL_ENGINE_TOKEN=${MAIL_ENGINE_TOKEN:-}" in (am.get("environment") or [])
    assert not am.get("env_file"), "the mail engine's secrets file also holds its database password"


@pytest.fixture
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from fastapi.testclient import TestClient

    from sidecar.app.mail_engine import chat, service

    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    monkeypatch.setenv("MAIL_ENGINE_TOKEN", "fixture-engine-token")
    # The database is down: nothing on this path may need it.
    monkeypatch.setattr(database_mod, "mongo_collection", None)
    monkeypatch.setattr(database_mod, "mongo_client", None)
    sent: list[tuple[list[str], str, str]] = []

    def _send(urls, title, body, notify_type="info"):
        sent.append((list(urls), title, body))
        return True

    monkeypatch.setattr(chat, "_notify_sync", _send)
    return TestClient(service.app), sent


def _am_payload(*, status: str = "firing", name: str = "MongoDBDown", delivery: str | None = "direct") -> dict:
    labels = {"alertname": name, "severity": "critical"}
    if delivery:
        labels["delivery"] = delivery
    return {
        "version": "4", "status": status, "receiver": "direct-chat", "groupKey": "{}:{alertname=\"x\"}",
        "groupLabels": {"alertname": name}, "commonLabels": labels, "commonAnnotations": {}, "externalURL": "http://am",
        "alerts": [{
            "status": status, "labels": labels, "fingerprint": "f1",
            "annotations": {"summary": "Database (MongoDB) not answering", "description": "The appliance's database has not answered for 1 minute."},
            "startsAt": "2026-12-20T19:00:00Z", "endsAt": "0001-01-01T00:00:00Z",
        }],
    }


_AUTH = {"Authorization": "Bearer fixture-engine-token"}
_CHANNEL = "slack://T0LABA02/B0LABA02/fixturefixturefixture0000"


def test_mongodb_down_reaches_chat_with_the_database_down(engine) -> None:
    from sidecar.app.mail_engine import direct_alerts

    client, sent = engine
    direct_alerts.remember_channels([_CHANNEL])
    r = client.post("/v1/alertmanager", json=_am_payload(), headers=_AUTH)
    assert r.status_code == 200, r.text
    assert len(sent) == 1
    urls, title, body = sent[0]
    assert urls == [_CHANNEL]
    assert title == "[Amastan · System] Database (MongoDB) not answering"
    assert "has not answered for 1 minute" in body
    r = client.post("/v1/alertmanager", json=_am_payload(status="resolved"), headers=_AUTH)
    assert r.status_code == 200
    assert sent[-1][1] == "[Amastan · System] Cleared: Database (MongoDB) not answering"


def test_the_direct_path_refuses_a_caller_without_the_token(engine, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.mail_engine import direct_alerts

    client, sent = engine
    direct_alerts.remember_channels([_CHANNEL])
    assert client.post("/v1/alertmanager", json=_am_payload()).status_code == 401
    assert client.post("/v1/alertmanager", json=_am_payload(), headers={"Authorization": "Bearer wrong"}).status_code == 401
    monkeypatch.setenv("MAIL_ENGINE_TOKEN", "")
    assert client.post("/v1/alertmanager", json=_am_payload(), headers={"Authorization": "Bearer "}).status_code == 503
    assert not sent


def test_only_direct_alerts_are_posted_on_this_path(engine) -> None:
    from sidecar.app.mail_engine import direct_alerts

    client, sent = engine
    direct_alerts.remember_channels([_CHANNEL])
    r = client.post("/v1/alertmanager", json=_am_payload(name="HighBlockRate", delivery=None), headers=_AUTH)
    assert r.status_code == 200
    assert not sent, "everything else goes through the bell and dispatch (it would post twice)"


def test_no_copy_of_the_channel_list_is_a_failure_not_silence(engine) -> None:
    client, sent = engine
    r = client.post("/v1/alertmanager", json=_am_payload(), headers=_AUTH)
    assert r.status_code == 503, "Alertmanager must retry and count a failure"
    assert not sent


def test_no_channel_configured_is_answered_without_posting(engine) -> None:
    from sidecar.app.mail_engine import direct_alerts

    client, sent = engine
    direct_alerts.remember_channels([])
    r = client.post("/v1/alertmanager", json=_am_payload(), headers=_AUTH)
    assert r.status_code == 200
    assert r.json().get("status") == "no_channels"
    assert not sent


def test_a_refused_post_asks_alertmanager_to_retry(engine, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.mail_engine import chat, direct_alerts

    client, _sent = engine
    direct_alerts.remember_channels([_CHANNEL])
    monkeypatch.setattr(chat, "_notify_sync", lambda *_a: False)
    assert client.post("/v1/alertmanager", json=_am_payload(), headers=_AUTH).status_code == 503


def test_the_channel_copy_follows_the_database_and_is_encrypted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.mail_engine import chat, direct_alerts
    from sidecar.app.mail_engine import settings as ms

    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    docs: dict[str, dict] = {}

    class _Coll:
        async def find_one(self, flt, *_a):
            return docs.get(flt["_id"])

        async def update_one(self, flt, upd, upsert=False):
            docs.setdefault(flt["_id"], {"_id": flt["_id"]}).update(upd["$set"])

    monkeypatch.setattr(chat, "_coll", lambda: _Coll())
    assert direct_alerts.cached_channels() is None
    docs["chat_channels"] = {"_id": "chat_channels", "urls_enc": ms.encrypt(json.dumps([_CHANNEL]))}
    assert asyncio.run(chat.load()) == [_CHANNEL]
    assert direct_alerts.cached_channels() == [_CHANNEL]
    asyncio.run(chat.save([], actor="admin"))
    assert direct_alerts.cached_channels() == []
    copy = next(p for p in (tmp_path / "engine").iterdir() if p.name != "settings.key")
    asyncio.run(chat.save([_CHANNEL], actor="admin"))
    assert _CHANNEL not in copy.read_text(encoding="utf-8")
    assert stat.S_IMODE(copy.stat().st_mode) == 0o600
    # A database that cannot be read leaves the copy as it was.
    monkeypatch.setattr(chat, "_coll", lambda: None)
    asyncio.run(chat.load())
    assert direct_alerts.cached_channels() == [_CHANNEL]


def _wait_for(check, what: str, seconds: float = 5.0) -> None:
    deadline = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.02)


def test_the_mail_engine_starts_and_posts_mongodb_down_while_mongodb_is_unreachable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round 2 (review P3): power loss, MongoDB does not come back, Docker restarts the mail engine.

    Before: the engine's start waited on MongoDB and crashed, so the direct MongoDBDown path was
    dead exactly when it is needed. Now it serves at once from the channel copy (token still
    required), keeps trying MongoDB, and finishes its start (channel copy refresh, inbound mail)
    once MongoDB answers.
    """
    from fastapi.testclient import TestClient

    from sidecar.app.mail_engine import chat, direct_alerts, inbound, outbound, service

    monkeypatch.setenv("MAIL_ENGINE_KEY_FILE", str(tmp_path / "engine" / "settings.key"))
    monkeypatch.setenv("MAIL_ENGINE_TOKEN", "fixture-engine-token")
    monkeypatch.setattr(database_mod, "mongo_collection", None)
    monkeypatch.setattr(database_mod, "mongo_client", None)
    direct_alerts.remember_channels([_CHANNEL])  # written while MongoDB was still up
    mongo = {"up": False, "tries": 0}

    async def init_mongo_worker() -> None:
        mongo["tries"] += 1
        if not mongo["up"]:
            raise ServerSelectionTimeoutError("mongodb:27017: [Errno 111] Connection refused")

    loads: list[int] = []
    started: list[int] = []
    sent: list[tuple[list[str], str, str]] = []

    async def load() -> list[str]:
        loads.append(1)
        return [_CHANNEL]

    def _send(urls, title, body, notify_type="info"):
        sent.append((list(urls), title, body))
        return True

    monkeypatch.setattr(database_mod, "init_mongo_worker", init_mongo_worker)
    monkeypatch.setattr(outbound, "ensure_indexes", AsyncMock())
    monkeypatch.setattr(chat, "load", load)
    monkeypatch.setattr(chat, "_notify_sync", _send)
    monkeypatch.setattr(inbound, "start", lambda _create: started.append(1) or [])
    # Short waits for the test (absent before the fix: the real behaviour decides, not a missing name).
    monkeypatch.setattr(service, "MONGO_FIRST_TRY_SECONDS", 0.2, raising=False)
    monkeypatch.setattr(service, "MONGO_RETRY_SECONDS", 0.05, raising=False)

    with TestClient(service.app) as client:
        r = client.post("/v1/alertmanager", json=_am_payload(), headers=_AUTH)
        assert r.status_code == 200, r.text
        assert r.json().get("status") == "sent"
        assert sent and sent[0][0] == [_CHANNEL]
        assert sent[0][1] == "[Amastan · System] Database (MongoDB) not answering"
        # The token check is the same as with MongoDB up.
        assert client.post("/v1/alertmanager", json=_am_payload()).status_code == 401
        assert client.post("/v1/alertmanager", json=_am_payload(), headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert len(sent) == 1
        # Honest about the rest: not ready without its database, inbound mail not started.
        assert client.get("/ready").status_code == 503
        assert not started and not loads
        _wait_for(lambda: mongo["tries"] >= 3, "the engine to keep trying MongoDB")
        mongo["up"] = True
        _wait_for(lambda: started, "the engine to finish its start once MongoDB answers")
        assert loads, "the channel copy is refreshed once MongoDB answers"


@pytest.mark.asyncio
async def test_mongodb_down_is_not_posted_to_chat_again_once_the_database_is_back(monkeypatch: pytest.MonkeyPatch) -> None:
    """Round 2 (review P3): Alertmanager already posted MongoDBDown (and its "Cleared") to chat
    through the mail engine. When MongoDB is back, the bell row it opens must not be posted to
    chat a second time by dispatch; other alerts and the SNMP trap are unchanged."""
    from datetime import timedelta

    from sidecar.app.notifications import dispatch
    from sidecar.tests.test_n25c_edge_policy_lag_redis_down import DownRedis
    from sidecar.tests.test_n25c_r2_notify_dispatch_redis_down import NOW, FakeDB, FakeMongoAnchor, _patch_mail

    db = FakeDB()
    db.set_server_now(NOW)
    monkeypatch.setattr(database_mod, "mongo_collection", FakeMongoAnchor(db))
    monkeypatch.setattr(database_mod, "redis_client", DownRedis())
    monkeypatch.setattr(database_mod, "background_leader", False)
    opened = NOW - timedelta(seconds=20)

    def row(key: str, name: str, labels: dict[str, str]) -> dict:
        return {
            "_id": key, "source": "alertmanager", "name": name, "severity": labels["severity"],
            "state": inbox.OPEN, "category": "system", "title": name, "summary": name, "count": 1,
            "first_seen": opened, "opened_at": opened, "last_seen": opened, "labels": labels,
        }

    rows = db["notifications_inbox"].docs
    rows["am:mongo"] = row("am:mongo", "MongoDBDown", {"alertname": "MongoDBDown", "severity": "critical", "delivery": "direct"})
    rows["am:lag"] = row("am:lag", "EdgePolicyChangeLag", {"alertname": "EdgePolicyChangeLag", "severity": "warning"})
    sends: list[dict] = []
    _patch_mail(monkeypatch, sends)

    assert await dispatch.dispatch_tick("holder-a", now=NOW) is not None
    chat_keys = [s["idempotency_key"] for s in sends if s["channel"] == "chat"]
    assert chat_keys == ["chat:am:lag:1"], f"MongoDBDown already reached chat directly: {chat_keys}"
    assert "am:mongo" in {s.get("key") for s in sends if s["channel"] == "snmp"}, "the SNMP trap has no direct path"

    for r in rows.values():
        r["state"], r["resolved_at"] = inbox.RESOLVED, NOW + timedelta(minutes=2)
    sends.clear()
    assert await dispatch.dispatch_tick("holder-a", now=NOW + timedelta(minutes=2)) is not None
    chat_keys = [s["idempotency_key"] for s in sends if s["channel"] == "chat"]
    assert chat_keys == ["chat-resolved:am:lag:1"], f"MongoDBDown's Cleared also came directly: {chat_keys}"


# --- LABA-07 / LABA-18 / LABA-15: Health ------------------------------------------------------------


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


@pytest.fixture
def _registry():
    registry_loader.load_registry_raw.cache_clear()
    yield
    registry_loader.load_registry_raw.cache_clear()


def _health_env(monkeypatch: pytest.MonkeyPatch, *, layout: str, pack: str, modules: str | None, down: tuple[str, ...] = ()) -> None:
    monkeypatch.setenv("SWG_LAYOUT", layout)
    monkeypatch.setenv("SWG_PACK", pack)
    if modules is None:
        monkeypatch.delenv("SWG_MODULES_ENABLED", raising=False)
    else:
        monkeypatch.setenv("SWG_MODULES_ENABLED", modules)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    for flag in (
        "FF_FILE_SCAN_ENABLED", "DLP_ENABLED", "DLP_WORKER_EXTERNAL", "DLP_ENGINE_CLASSIFY",
        "FF_DNS_BLOCKING_ENABLED", "FF_OPA_ENABLED", "FF_ZTNA_ENABLED", "FF_MAIL_PACK", "FF_URLVET_PACK",
    ):
        monkeypatch.setattr(config_mod, flag, False)

    class Resp:
        def __init__(self, code: int) -> None:
            self.status_code = code
            self.text = "ok"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            if any(part in str(url) for part in down):
                raise httpx.ConnectError("connection refused")
            return Resp(200)

    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "https")))
    monkeypatch.setattr(metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=("healthy", 1.0, "uds")))


@pytest.mark.asyncio
async def test_models_state_is_not_ready_while_the_ai_service_is_stopped(monkeypatch: pytest.MonkeyPatch, _registry) -> None:
    """LABA-07 (S44): Triton stopped, the top of Health still said models "ready"."""
    _health_env(monkeypatch, layout="standard", pack="community", modules="core,ai-edge", down=("/v2/health/ready",))
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    monkeypatch.setattr(config_mod, "TRITON_SOFT_HEALTH", False)
    body = await metrics_mod.dashboard_system_health(_user())
    triton = next(c for c in body["components"] if c["id"] == "triton")
    assert triton["status"] == "unhealthy"
    assert body["models_ready"] is False
    assert body["models_state"] == "not_ready"
    assert body["models_detail"] == "ai_service_unreachable"


@pytest.mark.asyncio
async def test_the_grafana_row_on_a_community_box_speaks_plainly(monkeypatch: pytest.MonkeyPatch, _registry) -> None:
    """LABA-18: "Grafana is off on lite (Prometheus + Alertmanager stay)." / "layout=lite"."""
    _health_env(monkeypatch, layout="lite", pack="community", modules=None)
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    body = await metrics_mod.dashboard_system_health(_user())
    row = next(c for c in body["components"] if c["id"] == "grafana")
    assert row["status"] == "not_in_edition", row
    words = f"{row.get('honesty') or ''} {row.get('detail') or ''}"
    assert "lite" not in words.lower() and "layout" not in words.lower(), words
    assert "Prometheus" not in words, "plain words, not component names the admin never sees"
    assert "alerts" in words


class _Redis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, ex=None, nx=False):
        if nx and key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def delete(self, *keys):
        return sum(1 for k in keys if self.kv.pop(k, None) is not None)


@pytest.mark.asyncio
async def test_ready_since_moves_after_a_reboot(monkeypatch: pytest.MonkeyPatch) -> None:
    """LABA-15 (S39): after a power cut "Proxy ready since" still showed the first boot."""
    monkeypatch.setattr(database_mod, "redis_client", _Redis())
    monkeypatch.setattr(metrics_mod, "_boot_id", lambda: "boot-1")
    first = await metrics_mod._ensure_ready_since(edge_ready=True)
    assert first
    assert await metrics_mod._ensure_ready_since(edge_ready=True) == first
    await asyncio.sleep(0.002)
    monkeypatch.setattr(metrics_mod, "_boot_id", lambda: "boot-2")
    after = await metrics_mod._ensure_ready_since(edge_ready=True)
    assert after and after != first and after > first


@pytest.mark.asyncio
async def test_ready_since_moves_after_the_proxy_was_seen_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "redis_client", _Redis())
    monkeypatch.setattr(metrics_mod, "_boot_id", lambda: "boot-1")
    first = await metrics_mod._ensure_ready_since(edge_ready=True)
    assert await metrics_mod._ensure_ready_since(edge_ready=False) is None, "not ready now: no 'ready since'"
    await asyncio.sleep(0.002)
    again = await metrics_mod._ensure_ready_since(edge_ready=True)
    assert again and again > first


@pytest.mark.asyncio
async def test_a_stamp_from_before_this_fix_is_replaced_and_an_unknown_boot_is_not_known(monkeypatch: pytest.MonkeyPatch) -> None:
    redis = _Redis()
    redis.kv[metrics_mod._READY_SINCE_REDIS_KEY] = "2026-12-01T08:00:00+00:00"
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(metrics_mod, "_boot_id", lambda: "boot-1")
    got = await metrics_mod._ensure_ready_since(edge_ready=True)
    assert got and got != "2026-12-01T08:00:00+00:00"
    monkeypatch.setattr(metrics_mod, "_boot_id", lambda: None)
    assert await metrics_mod._ensure_ready_since(edge_ready=True) is None
