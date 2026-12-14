"""M1 PR2: DNS block APIs + /ready independence from Blocky."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_identity, config, database
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.dns import blocky_client, store
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan


async def _admin_identity() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


def _enable_dns(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / "amastan-block.txt"
    path.write_text("# test\n", encoding="utf-8")
    monkeypatch.setattr(config, "FF_DNS_BLOCKING_ENABLED", True)
    monkeypatch.setattr(config, "BLOCKY_BLOCKLIST_PATH", str(path))
    monkeypatch.setattr(config, "BLOCKY_API_URL", "http://blocky:4000")
    return path


def _client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin_identity
    return TestClient(app_main.app)


def test_dns_block_add_and_list(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jwt_key_paths) -> None:
    path = _enable_dns(monkeypatch, tmp_path)
    monkeypatch.setattr(blocky_client, "refresh_lists", AsyncMock(return_value={"ok": True}))
    with _client(monkeypatch) as client:
        r = client.post("/dns/block", json={"domain": "evil.example", "list": "amastan"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["ok"] is True
        assert body["added"] is True
        listed = client.get("/dns/blocks")
        assert listed.status_code == 200
        assert "evil.example" in listed.json()["domains"]
    assert "evil.example" in path.read_text(encoding="utf-8")


def test_dns_block_delete(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jwt_key_paths) -> None:
    path = _enable_dns(monkeypatch, tmp_path)
    path.write_text("# hdr\nbad.test\n", encoding="utf-8")
    monkeypatch.setattr(blocky_client, "refresh_lists", AsyncMock(return_value={"ok": True}))
    with _client(monkeypatch) as client:
        r = client.delete("/dns/block", params={"domain": "bad.test", "list": "amastan"})
        assert r.status_code == 200, r.text
        assert r.json()["removed"] is True
    assert "bad.test" not in path.read_text(encoding="utf-8")


def test_dns_block_blocky_down_503(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jwt_key_paths) -> None:
    _enable_dns(monkeypatch, tmp_path)

    async def _fail() -> dict:
        raise RuntimeError("down")

    monkeypatch.setattr(blocky_client, "refresh_lists", _fail)
    with _client(monkeypatch) as client:
        r = client.post("/dns/block", json={"domain": "x.example"})
        assert r.status_code == 503
        assert r.json()["detail"] == "blocky_unavailable"


def test_admin_dns_status(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jwt_key_paths) -> None:
    """GET /api/v1/admin/dns/status honesty fields (PR4)."""
    _enable_dns(monkeypatch, tmp_path)
    monkeypatch.setattr(blocky_client, "ping_blocky", AsyncMock(return_value=True))
    with _client(monkeypatch) as client:
        r = client.get("/api/v1/admin/dns/status")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["blocky_up"] is True
        assert body["ff_dns_blocking_enabled"] is True
        assert body["list"] == "amastan"


def test_dns_ready_independent_of_blocky(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    async def _boom(*, timeout: float = 2.0) -> bool:
        raise AssertionError("/ready must not call ping_blocky")

    monkeypatch.setattr(blocky_client, "ping_blocky", _boom)
    monkeypatch.setattr(config, "DEV_MODE", True)
    monkeypatch.setattr(config, "models_ready_status", lambda: (True, "ok"))
    _patch_lifespan(monkeypatch)
    with TestClient(app_main.app) as client:
        r = client.get("/ready")
    assert r.status_code == 200


def test_dns_disabled_flag(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jwt_key_paths) -> None:
    _enable_dns(monkeypatch, tmp_path)
    monkeypatch.setattr(config, "FF_DNS_BLOCKING_ENABLED", False)
    monkeypatch.setattr(blocky_client, "refresh_lists", AsyncMock(return_value={"ok": True}))
    with _client(monkeypatch) as client:
        r = client.post("/dns/block", json={"domain": "y.example"})
        # The dns module is on only through FF_DNS_BLOCKING_ENABLED; off → module gate refuses first.
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "module_off"


def test_normalize_domain() -> None:
    assert store.normalize_domain("Evil.Example.") == "evil.example"
    with pytest.raises(ValueError):
        store.normalize_domain("not a domain")
