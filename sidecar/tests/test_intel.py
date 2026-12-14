"""M1 PR3: intel refresh/status + air-gap mirror."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_identity, config, database
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.intel import mirror, service
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_classify_branches import _patch_lifespan


async def _admin() -> Identity:
    return Identity(tenant_id="global", user_id="admin", claims={}, roles=["admin", "auditor"])


def _client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    _patch_lifespan(monkeypatch)
    database.redis_client = FakeRedis()
    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _admin
    return TestClient(app_main.app)


def test_intel_refresh_airgap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jwt_key_paths) -> None:
    mirror_dir = tmp_path / "mirror"
    mirror_dir.mkdir()
    (mirror_dir / "urlhaus.txt").write_text(
        "# sample\nhttps://evil.pr3.test/a\nhttps://evil.pr3.test/b\n", encoding="utf-8"
    )
    monkeypatch.setattr(config, "FF_INTEL_ENABLED", True)
    monkeypatch.setattr(config, "THREAT_FEED_ENABLED", True)
    monkeypatch.setattr(config, "INTEL_AIRGAP_MODE", True)
    monkeypatch.setattr(config, "INTEL_MIRROR_DIR", str(mirror_dir))
    monkeypatch.setattr(config, "INTEL_PUSH_BLOCKY", False)
    monkeypatch.setattr(config, "THREAT_FEED_MAX_URLS", 100)
    monkeypatch.setattr(config, "THREAT_FEED_BLOCK_TTL_SECONDS", 3600)

    with _client(monkeypatch) as client:
        r = client.post("/intel/refresh?airgap=true")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["ok"] is True
        assert body["airgap"] is True
        assert body["urls"] == 2
        st = client.get("/api/v1/intel/status")
        assert st.status_code == 200
        status = st.json()
        assert status["counts"]["urls"] == 2
        assert status["airgap"] is True


def test_intel_empty_mirror_inhibits_stale(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, jwt_key_paths) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(config, "FF_INTEL_ENABLED", True)
    monkeypatch.setattr(config, "THREAT_FEED_ENABLED", False)
    monkeypatch.setattr(config, "INTEL_AIRGAP_MODE", True)
    monkeypatch.setattr(config, "INTEL_MIRROR_DIR", str(empty))
    monkeypatch.setattr(config, "INTEL_PUSH_BLOCKY", False)
    with _client(monkeypatch) as client:
        r = client.post("/intel/refresh?airgap=true")
        assert r.status_code == 200, r.text
        assert r.json()["airgap_inhibit_stale"] is True


def test_intel_disabled_503(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    monkeypatch.setattr(config, "FF_INTEL_ENABLED", False)
    monkeypatch.setattr(config, "THREAT_FEED_ENABLED", False)
    with _client(monkeypatch) as client:
        r = client.post("/intel/refresh")
        assert r.status_code == 503


def test_mirror_parse(tmp_path: Path) -> None:
    d = tmp_path / "m"
    d.mkdir()
    (d / "openphish.txt").write_text("https://phish.example/x\n# c\n", encoding="utf-8")
    # point config via monkeypatch in caller — use direct parse
    urls = mirror.parse_feed_text((d / "openphish.txt").read_text())
    assert urls == ["https://phish.example/x"]


def test_intel_ready_unaffected(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    monkeypatch.setattr(config, "DEV_MODE", True)
    monkeypatch.setattr(config, "models_ready_status", lambda: (True, "ok"))
    _patch_lifespan(monkeypatch)
    with TestClient(app_main.app) as client:
        assert client.get("/ready").status_code == 200
