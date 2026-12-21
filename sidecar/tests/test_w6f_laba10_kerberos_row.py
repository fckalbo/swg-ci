"""LABA-10 (Lab A S43 / S41): the Health "Windows login (Kerberos)" row.

- Keycloak stopped: Windows login cannot work (the Negotiate exchange runs in Keycloak), so the row
  must not stay green on an old probe result.
- Redis restarted: for ~30 s the circuit breaker answers "open" and the Kerberos settings cannot be
  read. The row said "kerberos_config_missing", a false claim; it must say the state cannot be read
  (and still not be green).
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import admin_keycloak_kerberos as kk
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.auth import Identity
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_system_health import _patch_extras, _patch_optional_ffs_off

_FAKE_KEYTAB = b"\x05\x02" + b"\x00" * 64
_KEYCLOAK_URL = "http://keycloak.test:8080/realms/master"


def _user() -> Identity:
    return Identity(tenant_id="global", user_id="alice", claims={}, roles=["auditor"])


@pytest.fixture
def kerberos_ready(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """SSO on, a safely stored keytab, settings saved and a successful Negotiate probe."""
    kdir = tmp_path / "kerberos"
    kdir.mkdir()
    os.chmod(kdir, 0o2750)
    keytab = kdir / "idp.keytab"
    keytab.write_bytes(_FAKE_KEYTAB)
    os.chmod(keytab, 0o640)
    monkeypatch.setattr(config_mod, "SWG_SSO_ENABLED", True)
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_GID", os.getgid())
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_DIR", str(kdir))
    monkeypatch.setattr(config_mod, "SWG_KERBEROS_IDP_KEYTAB_PATH", str(keytab))
    redis = FakeRedis()
    redis.kv[kk.KERBEROS_CONFIG_REDIS_KEY] = '{"configured": true}'
    redis.kv[kk.KERBEROS_LAST_PROBE_REDIS_KEY] = '{"ok": true, "probe_id": "spnego_probe"}'
    monkeypatch.setattr(database_mod, "redis_client", redis)
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    monkeypatch.setenv("DASHBOARD_KEYCLOAK_HEALTH", _KEYCLOAK_URL)
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8001")
    # Past the first minutes of the container: a silent Keycloak is a problem, not "starting".
    monkeypatch.setattr(metrics_mod, "_container_age_seconds", lambda: 3600.0)
    _patch_extras(monkeypatch, healthy=True)
    _patch_optional_ffs_off(monkeypatch)
    return redis


def _client(keycloak_up: bool):
    class Resp:
        def __init__(self, code: int) -> None:
            self.status_code = code
            self.text = "ready"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            if str(url).startswith("http://keycloak.test") and not keycloak_up:
                raise metrics_mod.httpx.ConnectError("keycloak stopped")
            return Resp(200)

    return lambda *a, **k: FakeClient()


async def _rows(monkeypatch: pytest.MonkeyPatch, *, keycloak_up: bool) -> dict[str, dict]:
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", _client(keycloak_up))
    body = await metrics_mod.dashboard_system_health(_user())
    return {c["id"]: c for c in body["components"]}


@pytest.mark.asyncio
async def test_kerberos_row_green_when_keycloak_answers(kerberos_ready, monkeypatch: pytest.MonkeyPatch) -> None:
    rows = await _rows(monkeypatch, keycloak_up=True)
    assert rows["keycloak"]["status"] == "healthy"
    assert rows["kerberos"]["status"] == "healthy", rows["kerberos"]


@pytest.mark.asyncio
async def test_kerberos_row_not_green_while_keycloak_is_down(kerberos_ready, monkeypatch: pytest.MonkeyPatch) -> None:
    rows = await _rows(monkeypatch, keycloak_up=False)
    assert rows["keycloak"]["status"] == "unhealthy"
    krb = rows["kerberos"]
    assert krb["status"] == "unhealthy", krb
    assert krb.get("windows_login_status") != "working", krb
    assert "identity service" in str(krb.get("detail", "")).lower(), krb


@pytest.mark.asyncio
async def test_kerberos_row_does_not_claim_missing_settings_while_redis_breaker_is_open(
    kerberos_ready, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S41: the breaker stays open ~30 s after a Redis restart; the settings are still saved."""
    from sidecar.circuit_breaker import circuit_breaker as cb

    monkeypatch.setattr(cb, "state", cb.OPEN)
    monkeypatch.setattr(cb, "open_until", time.monotonic() + 30)
    rows = await _rows(monkeypatch, keycloak_up=True)
    krb = rows["kerberos"]
    assert krb["status"] != "healthy", krb
    assert krb.get("detail") != "kerberos_config_missing", krb
    assert krb.get("detail") != "spnego_not_verified", krb
    assert krb["status"] == "unknown", krb
    assert "cannot be read" in str(krb.get("detail", "")), krb
