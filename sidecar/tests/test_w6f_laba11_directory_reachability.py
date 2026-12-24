"""LABA-11 (Lab A S48): a domain controller outage is noticed without anyone pressing Test.

Before: only Test connection, OU browse or a sync raised "Directory (AD / LDAP) unreachable", an
identity item that never reaches chat; Health stayed "all healthy". Now the background leader
checks the configured directory every minute without binding (a TCP connect to the host and port
of the provider's connection URL; the bind password is never read), Health has a "directory" row,
and a System alert (chat goes to System and Security only) opens once the directory has not
answered for the grace period, and clears when it answers again.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest

from sidecar.app import admin_keycloak_ldap as kl
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.directory_sync import reachability as dr
from sidecar.app.notifications import catalog, dispatch, inbox, preferences
from sidecar.tests.conftest import FakeRedis

EVENT = "system.directory_unreachable"
BIND_SECRET = "bind-secret-never-read-7"


@pytest.fixture
def redis(monkeypatch: pytest.MonkeyPatch) -> FakeRedis:
    r = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    return r


@pytest.fixture
def published(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict]]:
    sent: list[tuple[str, dict]] = []

    class Svc:
        async def publish(self, event_id: str, **fields):
            sent.append((event_id, fields))

    monkeypatch.setattr(dr, "get_notification_service", lambda: Svc())
    return sent


def test_parse_targets_from_connection_url() -> None:
    assert dr.parse_targets("ldaps://dc01.corp.example:636") == [("dc01.corp.example", 636)]
    assert dr.parse_targets("ldap://10.0.0.5") == [("10.0.0.5", 389)]
    assert dr.parse_targets("ldaps://dc1.corp.example ldap://dc2.corp.example:3268") == [
        ("dc1.corp.example", 636),
        ("dc2.corp.example", 3268),
    ]
    assert dr.parse_targets("") == []
    assert dr.parse_targets("http://not-ldap.example") == []


@pytest.mark.asyncio
async def test_probe_asks_keycloak_to_connect_without_binding(redis, monkeypatch: pytest.MonkeyPatch) -> None:
    """W9-4 (ruling LDAP SOURCE, approved retarget of ``test_probe_is_a_plain_tcp_connect``): the probe
    is Keycloak's own ``testConnection`` from Keycloak's path; the sidecar never connects itself."""
    from sidecar.tests import test_w9_4_directory_probe_path as kcfake

    sidecar_connects = kcfake.install_directory_fakes(monkeypatch)
    kcfake.FakeKC.answering = {"ldaps://dc01.corp.example:636"}
    ok, _detail = await dr.probe_targets([("dc01.corp.example", 636)])
    assert ok is True
    kcfake.FakeKC.answering = set()
    ok, detail = await dr.probe_targets([("dc01.corp.example", 636)])
    assert ok is False and detail
    assert sidecar_connects == []
    for _m, _u, body in kcfake.FakeKC.calls:
        assert body.get("action") == "testConnection" and "bindCredential" not in body and "componentId" not in body


@pytest.mark.asyncio
async def test_any_answering_controller_is_enough(redis, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.tests import test_w9_4_directory_probe_path as kcfake

    sidecar_connects = kcfake.install_directory_fakes(monkeypatch)
    kcfake.FakeKC.answering = {"ldap://dc02.corp.example:389"}
    ok, _ = await dr.probe_targets([("dc01.corp.example", 636), ("dc02.corp.example", 389)])
    assert ok is True
    assert sidecar_connects == []


@pytest.mark.asyncio
async def test_targets_come_from_keycloak_without_the_bind_password(
    redis, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def token(_client):
        return "tok"

    async def comps(_client, _token):
        return [
            {
                "id": "c1",
                "providerId": "ldap",
                "name": config_mod.KEYCLOAK_LDAP_COMPONENT_NAME,
                "config": {"connectionUrl": ["ldap://dc01.corp.example:389"], "bindCredential": [BIND_SECRET]},
            }
        ]

    async def never(*_a, **_k):
        raise AssertionError("the reachability check must never read the bind password")

    monkeypatch.setattr(kl, "_master_token", token)
    monkeypatch.setattr(kl, "_list_user_storage_components", comps)
    monkeypatch.setattr(kl, "_resolve_ldap_bind_password", never)
    monkeypatch.setattr(kl, "_kc_configured", lambda: True)
    caplog.set_level(logging.DEBUG)
    targets = await dr.load_targets()
    assert targets == [("dc01.corp.example", 389)]
    # Kept (host and port only) for when Keycloak itself does not answer.
    stored = json.dumps(redis.kv)
    assert "dc01.corp.example" in stored
    assert BIND_SECRET not in stored
    assert BIND_SECRET not in caplog.text

    async def down(_client):
        raise kl.KeycloakUnreachable()

    monkeypatch.setattr(kl, "_master_token", down)
    assert await dr.load_targets() == [("dc01.corp.example", 389)]


@pytest.mark.asyncio
async def test_sso_off_means_no_directory(redis, monkeypatch: pytest.MonkeyPatch, published) -> None:
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", False)
    state = await dr.check_once()
    assert state["state"] == "not_configured"
    assert published == []


def _probe_answers(monkeypatch: pytest.MonkeyPatch, answers: list[bool]) -> None:
    """W9-4: the probe is Keycloak's testConnection now; these tests pin the grace logic, so the probe
    result is given directly (one value per check, the last one repeats)."""

    async def probe(_targets):
        ok = answers.pop(0) if len(answers) > 1 else answers[0]
        return ok, "" if ok else "directory not reachable"

    monkeypatch.setattr(dr, "probe_targets", probe)


@pytest.mark.asyncio
async def test_alert_after_grace_then_clear(redis, monkeypatch: pytest.MonkeyPatch, published) -> None:
    clock = [1_000_000.0]
    monkeypatch.setattr(dr, "_now", lambda: clock[0])
    monkeypatch.setattr(dr, "load_targets", AsyncMock(return_value=[("dc01.corp.example", 636)]))
    _probe_answers(monkeypatch, [False])

    state = await dr.check_once()
    assert state["state"] == "unreachable"
    assert published == []  # one missed check is not an outage yet
    clock[0] += dr.GRACE_SECONDS - 1
    await dr.check_once()
    assert published == []
    clock[0] += 2
    await dr.check_once()
    assert [e for e, _f in published] == [EVENT]
    assert published[0][1].get("active", True) is True
    clock[0] += 60
    await dr.check_once()
    assert len(published) == 1  # not re-sent every minute

    _probe_answers(monkeypatch, [True])
    clock[0] += 60
    state = await dr.check_once()
    assert state["state"] == "reachable"
    assert published[-1][0] == EVENT and published[-1][1].get("active") is False


@pytest.mark.asyncio
async def test_short_blip_raises_nothing(redis, monkeypatch: pytest.MonkeyPatch, published) -> None:
    clock = [2_000_000.0]
    monkeypatch.setattr(dr, "_now", lambda: clock[0])
    monkeypatch.setattr(dr, "load_targets", AsyncMock(return_value=[("dc01.corp.example", 636)]))
    _probe_answers(monkeypatch, [False])
    await dr.check_once()
    _probe_answers(monkeypatch, [True])
    clock[0] += 60
    await dr.check_once()
    assert published == []


@pytest.mark.asyncio
async def test_unknown_target_is_not_reported_reachable(redis, monkeypatch: pytest.MonkeyPatch, published) -> None:
    """Keycloak down and no kept target: the check cannot tell, so it must not say reachable."""
    monkeypatch.setattr(dr, "load_targets", AsyncMock(return_value=None))
    state = await dr.check_once()
    assert state["state"] == "unknown"


def test_alert_is_a_system_item_that_reaches_chat() -> None:
    entry = catalog.build_event_catalog(sso_enabled=True)[EVENT]
    assert entry.domain.value == "system"
    # SSO off: no Keycloak, so no directory; the SSO-off catalog surface stays as pinned.
    assert EVENT not in catalog.build_event_catalog(sso_enabled=False)
    assert preferences.category_for(EVENT, "warning") == "system"
    title, todo = inbox.guidance(EVENT, "")
    assert "directory" in title.lower()
    assert "local appliance account" in todo.lower()
    now = datetime.now(timezone.utc)
    item = {
        "id": f"evt:{EVENT}",
        "name": EVENT,
        "severity": entry.default_severity.value,
        "state": inbox.OPEN,
        "opened_at": now,
        "first_seen": now,
        "title": title,
        "count": 1,
    }
    posts, _st = dispatch.chat_plan(None, [item], now)
    assert len(posts) == 1 and posts[0]["idempotency_key"] == f"chat:evt:{EVENT}:1"


# --- Health row -------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_health_row_reports_the_last_check(redis, monkeypatch: pytest.MonkeyPatch, published) -> None:
    """W9-4 approved retarget: the probe moves from a sidecar socket to the Keycloak test fake; the
    states checked (unhealthy, not_configured, healthy, stale -> unknown) are unchanged."""
    from sidecar.app import metrics_api
    from sidecar.tests import test_w9_4_directory_probe_path as kcfake

    kcfake.install_directory_fakes(monkeypatch)
    clock = [3_000_000.0]
    monkeypatch.setattr(dr, "_now", lambda: clock[0])
    monkeypatch.setattr(dr, "load_targets", AsyncMock(return_value=[("dc01.corp.example", 636)]))
    kcfake.FakeKC.answering = set()
    await dr.check_once()
    row = await metrics_api._directory_reachability_row()
    assert row["id"] == "directory"
    assert row["status"] == "unhealthy", row
    assert row.get("unreachable_since"), row

    monkeypatch.setattr(dr, "load_targets", AsyncMock(return_value=[]))
    await dr.check_once()
    row = await metrics_api._directory_reachability_row()
    assert row["status"] == "not_configured", row

    # A check that stopped running cannot vouch for the directory.
    monkeypatch.setattr(dr, "load_targets", AsyncMock(return_value=[("dc01.corp.example", 636)]))
    kcfake.FakeKC.answering = {"ldaps://dc01.corp.example:636"}
    await dr.check_once()
    assert (await metrics_api._directory_reachability_row())["status"] == "healthy"
    clock[0] += dr.STALE_AFTER_SECONDS + 1
    assert (await metrics_api._directory_reachability_row())["status"] == "unknown"


@pytest.mark.asyncio
async def test_health_row_unknown_when_state_cannot_be_read(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import metrics_api

    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    row = await metrics_api._directory_reachability_row()
    assert row["status"] == "unknown", row
