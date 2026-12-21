"""W3-S1 F-036: licence token survives Redis FLUSHALL via on-disk file under the data volume."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.licensing import store as license_store
from sidecar.app.licensing.schema import LicensePayload, LicenseStatus


class _FakeRedis:
    def __init__(self):
        self.data: dict[str, str] = {}

    async def set(self, key, value, **_kwargs):
        self.data[str(key)] = value if isinstance(value, str) else str(value)
        return True

    async def get(self, key):
        return self.data.get(str(key))

    async def delete(self, *keys):
        n = 0
        for k in keys:
            if str(k) in self.data:
                del self.data[str(k)]
                n += 1
        return n

    async def incr(self, key):
        cur = int(self.data.get(str(key), "0") or "0") + 1
        self.data[str(key)] = str(cur)
        return cur

    def flushall(self):
        self.data.clear()


@pytest.mark.asyncio
async def test_licence_reloaded_from_file_after_redis_flush(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "license" / "active.token"
    monkeypatch.setattr(config_mod, "SWG_DATA_ROOT", str(tmp_path), raising=False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ACTIVE_PATH", str(path), raising=False)
    monkeypatch.setattr(license_store, "_LICENSE_DATA_ROOT", tmp_path, raising=False)
    redis = _FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)

    token = "eyJtest.licence.token"
    payload = LicensePayload.model_validate(
        {
            "lic_id": "lic-test-1",
            "deployment_id": "dep-0123456789abcdef",
            "pack_type": "community_lite",
            "customer_name": "Test",
            "customer_id": "cus-1",
            "max_users": 25,
            "enabled_features": [],
            "issued_at": 1_700_000_000,
            "expires_at": 2_000_000_000,
        }
    )

    # save must write Redis and the file (0600)
    await license_store.save_active_license(token, payload)
    assert path.is_file(), "licence file must be written under the data volume path"
    assert (path.stat().st_mode & 0o777) == 0o600
    assert path.read_text(encoding="utf-8").strip() == token
    assert redis.data.get("swg:license:active:token") == token

    redis.flushall()
    license_store._invalidate_cache()
    assert await license_store._load_token_from_redis() is None

    # resolve must refill Redis from the file
    def fake_verify(tok: str, **_kw):
        assert tok == token
        return payload, LicenseStatus.ACTIVE, "ok"

    monkeypatch.setattr(license_store, "verify_license_token", fake_verify)

    async def no_binding(*_a, **_k):
        return None

    monkeypatch.setattr("sidecar.app.licensing.identity.binding_problem", no_binding)
    monkeypatch.setattr("sidecar.app.licensing.clock_guard.check_and_bump_clock", AsyncMock(return_value=None))

    ctx = await license_store.resolve_license_context(force_refresh=True)
    assert ctx.status == LicenseStatus.ACTIVE
    assert ctx.payload is not None and ctx.payload.lic_id == "lic-test-1"
    assert redis.data.get("swg:license:active:token") == token
