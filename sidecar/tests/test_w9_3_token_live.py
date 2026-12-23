"""W9-3 live check in the sidecar test client: an auditor ``amst_`` token reads both routes the
Zabbix template and the Nagios check poll, with no production change (docs/design/w9-3-zabbix.md).

- ``GET /api/dashboard/system-health`` answers 200 with the fields the template reads
  (``components[].id/name/status``).
- ``GET /admin/notifications`` answers 200 with ``alertmanager.reachable`` and
  ``alertmanager.alerts[].name/state``: the template's Alertmanager read.
- A revoked token gets 401: the template's "health API not answering" case.

Probes and stores are faked (pattern of test_system_health.py and test_api_tokens.py); no network.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import metrics_api as metrics_mod
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.test_api_tokens import FakeApiTokens

HEALTH = "/api/dashboard/system-health"
ALERTS = "/admin/notifications"
AM_ALERTS = [
    {"labels": {"alertname": "SidecarDown", "severity": "critical"}, "status": {"state": "active"}, "annotations": {}},
    {"labels": {"alertname": "HostMemoryHigh", "severity": "warning"}, "status": {"state": "suppressed"}, "annotations": {}},
]


class _Resp:
    def __init__(self, status_code: int, payload: Any = None, text: str = "ready") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("no JSON")
        return self._payload


class _FakeAsyncClient:
    """Every probe answers 200 "ready"; Alertmanager lists AM_ALERTS; Prometheus queries 404."""

    def __init__(self, *_a: Any, **_k: Any) -> None:
        pass

    async def __aenter__(self) -> "_FakeAsyncClient":
        return self

    async def __aexit__(self, *_a: Any) -> None:
        return None

    async def get(self, url: str, *_a: Any, **_k: Any) -> _Resp:
        if str(url).endswith("/api/v2/alerts"):
            return _Resp(200, AM_ALERTS)
        if "/api/v1/query" in str(url):
            return _Resp(404)
        return _Resp(200)


@pytest.fixture
def client_and_token(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    session_env(monkeypatch, tmp_path, [account("root", ["superadmin"])])
    store = FakeApiTokens()
    monkeypatch.setattr(database_mod, "authenticated_collection", lambda name: store if name == "api_tokens" else None)
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", _FakeAsyncClient)
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setattr(metrics_mod, "_system_health_probe_goblin_hop", AsyncMock(return_value=("healthy", 1.0, "https")))
    monkeypatch.setattr(metrics_mod, "_system_health_probe_host_agent", AsyncMock(return_value=("healthy", 1.0, "uds")))
    for flag in ("FF_FILE_SCAN_ENABLED", "FF_DNS_BLOCKING_ENABLED", "FF_OPA_ENABLED", "FF_ZTNA_ENABLED", "FF_MAIL_PACK", "FF_URLVET_PACK"):
        monkeypatch.setattr(config_mod, flag, False)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        made = client.post(
            "/admin/api-tokens",
            json={"name": "zabbix", "role": "auditor", "expires_in_days": 30},
            headers=cookie_header(sid),
        )
        assert made.status_code == 200, made.text
        assert made.json()["role"] == "auditor"
        token = made.json()["token"]
        assert token.startswith("amst_")
        client.cookies.clear()
        yield client, token, made.json()["token_id"], sid


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_auditor_token_reads_system_health(client_and_token) -> None:
    client, token, _tid, _sid = client_and_token
    r = client.get(HEALTH, headers=_bearer(token))
    assert r.status_code == 200, r.text
    body = r.json()
    rows = body["components"]
    assert rows and all({"id", "name", "status"} <= set(row) for row in rows)
    ids = {row["id"] for row in rows}
    assert {"haproxy", "proxy", "redis", "mongodb"} <= ids
    assert body["edge_ready"] is True


def test_auditor_token_reads_alertmanager_state(client_and_token) -> None:
    client, token, _tid, _sid = client_and_token
    r = client.get(ALERTS, headers=_bearer(token))
    assert r.status_code == 200, r.text
    am = r.json()["alertmanager"]
    assert am["reachable"] is True
    # Active alerts only: a silenced/inhibited one is not listed (the bell's rule; the template follows it).
    assert [(a["name"], a["state"]) for a in am["alerts"]] == [("SidecarDown", "active")]


def test_revoked_token_is_refused(client_and_token) -> None:
    client, token, tid, sid = client_and_token
    gone = client.post("/admin/api-tokens/revoke", json={"token_id": tid}, headers=cookie_header(sid))
    assert gone.status_code == 200, gone.text
    client.cookies.clear()
    assert client.get(HEALTH, headers=_bearer(token)).status_code == 401
    assert client.get(ALERTS, headers=_bearer(token)).status_code == 401
