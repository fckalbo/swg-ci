"""V3 Phase 3 — DLP HTTP ingress, Redis offload, and sentinel enforcement."""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.dlp.smtp import format_smtp_block_response
from sidecar.app.licensing.schema import Feature, LicenseContext, LicensePayload, LicenseStatus
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_dlp_streaming import _licensed_dlp_context
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

_VALID_PAN = "4111111111111111"


def _missing_license_context() -> LicenseContext:
    return LicenseContext(status=LicenseStatus.MISSING, message="No active license in Redis")


def _no_dlp_feature_context() -> LicenseContext:
    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-no-dlp",
        deployment_id="dep-test",
        customer_name="No DLP",
        tenant_id="t-acme",
        issued_at=now - 3600,
        expires_at=now + 86400,
        max_users=10,
        enabled_features=[Feature.CATEGORY_BLOCKING.value],
        jti="no-dlp-jti",
    )
    return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now, message="active")


def _patch_dlp_ingress(
    monkeypatch: pytest.MonkeyPatch,
    fake_redis: FakeRedis,
    *,
    license_ctx_factory,
) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(config_mod, "DLP_ENABLED", True)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    database_mod.redis_client = fake_redis
    app_main.database.redis_client = fake_redis

    coll = MagicMock()
    coll.insert_one = AsyncMock()
    database_mod.dlp_events_collection = coll
    app_main.database.dlp_events_collection = coll

    async def _ctx(*_a: Any, **_k: Any) -> LicenseContext:
        return license_ctx_factory()

    monkeypatch.setattr("sidecar.app.licensing.guard.resolve_license_context", _ctx)
    monkeypatch.setattr("sidecar.app.dlp.scanner.resolve_license_context", _ctx)
    monkeypatch.setattr(
        "sidecar.app.licensing.store.get_active_lic_id",
        AsyncMock(return_value="lic-dlp-test"),
    )


@pytest.fixture
def dlp_client(monkeypatch: pytest.MonkeyPatch, fake_redis: FakeRedis) -> TestClient:
    _patch_dlp_ingress(monkeypatch, fake_redis, license_ctx_factory=_licensed_dlp_context)
    return TestClient(app_main.app)


def test_multipart_pan_upload_returns_403_with_sentinel_header(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    fake_redis: FakeRedis,
) -> None:
    """Authorized multipart upload with a Luhn-valid PAN is blocked with X-SWG-DLP sentinel."""
    _patch_dlp_ingress(monkeypatch, fake_redis, license_ctx_factory=_licensed_dlp_context)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    client = TestClient(app_main.app)

    payload = f"invoice total card {_VALID_PAN} end".encode()
    response = client.post(
        "/api/admin/dlp/classify",
        files={"file": ("invoice.txt", payload, "text/plain")},
        headers={"Authorization": f"Bearer {tok}"},
    )

    assert response.status_code == 403
    assert response.headers.get("X-SWG-DLP") == "BLOCK_VIOLATION"
    assert response.headers.get("X-SWG-DLP-Correlation-Id")
    body = response.json()
    assert body["verdict"] == "BLOCK"
    assert body["tenant_id"] == "t-acme"
    assert body["scan_path"] == "sync"


def test_clean_upload_returns_200_allow(
    dlp_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    response = dlp_client.post(
        "/api/admin/dlp/classify",
        files={"file": ("safe.txt", b"no sensitive data here", "text/plain")},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert response.status_code == 200
    assert response.headers.get("X-SWG-DLP") == "ALLOW"
    assert response.json()["verdict"] == "ALLOW"


def test_large_file_enqueued_to_redis_without_blocking_api(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    fake_redis: FakeRedis,
) -> None:
    """Payloads over the sync byte budget return 202 PENDING and land on swg:dlp:jobs."""
    _patch_dlp_ingress(monkeypatch, fake_redis, license_ctx_factory=_licensed_dlp_context)
    monkeypatch.setattr(config_mod, "DLP_SYNC_MAX_BYTES", 512)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    client = TestClient(app_main.app)

    large_body = b"X" * 2048
    response = client.post(
        "/api/admin/dlp/classify",
        files={"file": ("big.bin", large_body, "application/octet-stream")},
        headers={"Authorization": f"Bearer {tok}"},
    )

    assert response.status_code == 202
    assert response.headers.get("X-SWG-DLP") == "PENDING"
    body = response.json()
    assert body["status"] == "pending"
    assert body["scan_path"] == "async"
    assert body["content_length"] == 2048

    jobs = fake_redis.streams.get(config_mod.DLP_JOBS_STREAM_NAME, [])
    assert len(jobs) == 1
    _msg_id, fields = jobs[0]
    assert fields["tenant_id"] == "t-acme"
    assert fields["content_length"] == "2048"
    assert fields["spool_key"]


def test_oversized_upload_rejected_at_spool_limit(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    fake_redis: FakeRedis,
) -> None:
    """Uploads above MAX_FILE_SPOOL_SIZE are rejected with 413 before Redis spool grows."""
    from sidecar.app.dlp.queue import MAX_FILE_SPOOL_SIZE

    _patch_dlp_ingress(monkeypatch, fake_redis, license_ctx_factory=_licensed_dlp_context)
    monkeypatch.setattr(config_mod, "DLP_SYNC_MAX_BYTES", 512)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    client = TestClient(app_main.app)

    response = client.post(
        "/api/admin/dlp/classify",
        content=b"x",
        headers={
            "Authorization": f"Bearer {tok}",
            "Content-Type": "application/octet-stream",
            "Content-Length": str(MAX_FILE_SPOOL_SIZE + 1),
        },
    )

    assert response.status_code == 413
    assert "spool limit" in response.json()["detail"].lower()
    assert not fake_redis.streams.get(config_mod.DLP_JOBS_STREAM_NAME)


def test_content_length_header_triggers_slow_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    fake_redis: FakeRedis,
) -> None:
    _patch_dlp_ingress(monkeypatch, fake_redis, license_ctx_factory=_licensed_dlp_context)
    monkeypatch.setattr(config_mod, "DLP_SYNC_MAX_BYTES", 1024)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    client = TestClient(app_main.app)

    response = client.post(
        "/api/admin/dlp/classify",
        content=b"small",
        headers={
            "Authorization": f"Bearer {tok}",
            "Content-Type": "text/plain",
            "Content-Length": "5000",
        },
    )

    assert response.status_code == 202
    assert response.headers.get("X-SWG-DLP") == "PENDING"
    assert fake_redis.streams.get(config_mod.DLP_JOBS_STREAM_NAME)


def test_missing_license_returns_402(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    fake_redis: FakeRedis,
) -> None:
    _patch_dlp_ingress(monkeypatch, fake_redis, license_ctx_factory=_missing_license_context)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    client = TestClient(app_main.app)

    response = client.post(
        "/api/admin/dlp/classify",
        files={"file": ("x.txt", b"hello", "text/plain")},
        headers={"Authorization": f"Bearer {tok}"},
    )

    assert response.status_code == 402
    detail = response.json()["detail"]
    assert detail["required_feature"] == Feature.DLP_SCANNING.value


def test_license_without_dlp_feature_returns_403(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    fake_redis: FakeRedis,
) -> None:
    _patch_dlp_ingress(monkeypatch, fake_redis, license_ctx_factory=_no_dlp_feature_context)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="t-acme")
    client = TestClient(app_main.app)

    response = client.post(
        "/api/admin/dlp/classify",
        files={"file": ("x.txt", b"hello", "text/plain")},
        headers={"Authorization": f"Bearer {tok}"},
    )

    assert response.status_code == 403
    detail = response.json()["detail"]
    assert detail["required_feature"] == Feature.DLP_SCANNING.value


def test_smtp_block_response_matches_spec() -> None:
    line = format_smtp_block_response(signature_id="PCI_PAN_LUHN", correlation_id="cid-123")
    assert line.startswith("550 5.7.1 Delivery Denied: Security Policy Violation")
    assert "PCI_PAN_LUHN" in line
    assert "cid-123" in line
