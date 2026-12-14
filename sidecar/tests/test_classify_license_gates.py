"""POST /classify license gates: email channel feature + optional data-plane enforcement."""

from __future__ import annotations

import re

import time
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.licensing.schema import Feature, LicenseContext, LicensePayload, LicenseStatus
from sidecar.tests.test_classify_branches import _patch_lifespan


def _identity() -> auth_mod.Identity:
    return auth_mod.Identity(tenant_id="global", user_id="tester", claims={}, roles=[])


async def _override_identity(_request: Request) -> auth_mod.Identity:
    return _identity()


def _active_context(*, features: list[str]) -> LicenseContext:
    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-classify-test",
        deployment_id="dep-test",
        tenant_id="global",
        issued_at=now - 3600,
        expires_at=now + 86400 * 30,
        enabled_features=features,
        jti="classify-gate-jti",
    )
    return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now, message="active")


def _patch_classify_license(
    monkeypatch: pytest.MonkeyPatch,
    *,
    license_ctx_factory,
) -> None:
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity

    async def _ctx(*_a: Any, **_k: Any) -> LicenseContext:
        return license_ctx_factory()

    monkeypatch.setattr("sidecar.app.licensing.guard.resolve_license_context", _ctx)


def _classify_post(
    monkeypatch: pytest.MonkeyPatch,
    license_ctx_factory,
    *,
    payload: dict[str, object],
):
    _patch_classify_license(monkeypatch, license_ctx_factory=license_ctx_factory)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    with TestClient(app_main.app) as client:
        return client.post("/classify", json=payload)


def test_email_channel_missing_license_returns_402(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", False)
    response = _classify_post(
        monkeypatch,
        license_ctx_factory=lambda: LicenseContext(
            status=LicenseStatus.MISSING,
            message="No active license in Redis",
        ),
        payload={"url": "https://mail.example/", "method": "GET", "channel": "email"},
    )
    assert response.status_code == 402
    detail = response.json()["detail"]
    assert detail["required_feature"] == Feature.EMAIL_FILTERING.value


def test_email_channel_without_feature_returns_403(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", False)
    response = _classify_post(
        monkeypatch,
        license_ctx_factory=lambda: _active_context(features=[Feature.CATEGORY_BLOCKING.value]),
        payload={"url": "https://mail.example/", "method": "GET", "channel": "email"},
    )
    assert response.status_code == 403
    detail = response.json()["detail"]
    assert detail["required_feature"] == Feature.EMAIL_FILTERING.value


def test_email_channel_with_feature_allows_classify(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", False)
    response = _classify_post(
        monkeypatch,
        license_ctx_factory=lambda: _active_context(features=[Feature.EMAIL_FILTERING.value]),
        payload={"url": "https://mail.example/", "method": "GET", "channel": "email"},
    )
    assert response.status_code == 200


def test_web_channel_skips_email_feature_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", False)
    response = _classify_post(
        monkeypatch,
        license_ctx_factory=lambda: LicenseContext(
            status=LicenseStatus.MISSING,
            message="No active license in Redis",
        ),
        payload={"url": "https://example.com/", "method": "GET", "channel": "web"},
    )
    assert response.status_code == 200


def test_data_plane_gate_missing_license_returns_402(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", True)
    response = _classify_post(
        monkeypatch,
        license_ctx_factory=lambda: LicenseContext(
            status=LicenseStatus.MISSING,
            message="No active license in Redis",
        ),
        payload={"url": "https://example.com/", "method": "GET", "channel": "web"},
    )
    assert response.status_code == 402
    detail = response.json()["detail"]
    assert detail["code"] == LicenseStatus.MISSING.value
    assert "required_feature" not in detail
    assert detail["fault_type"] == "license"
    html = detail["license_html"]
    assert "license required" in html.lower()
    assert "Submit appeal" not in html
    text = re.sub(r"<[^>]+>", "", html).lower()  # the page emphasises "<strong>not</strong>"
    assert "not a web security policy block" in text


def test_email_channel_missing_license_includes_license_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", False)
    response = _classify_post(
        monkeypatch,
        license_ctx_factory=lambda: LicenseContext(
            status=LicenseStatus.MISSING,
            message="No active license in Redis",
        ),
        payload={"url": "https://mail.example/", "method": "GET", "channel": "email"},
    )
    assert response.status_code == 402
    detail = response.json()["detail"]
    assert detail["fault_type"] == "license"
    assert Feature.EMAIL_FILTERING.value in detail["license_html"]
    assert "Submit appeal" not in detail["license_html"]


def test_data_plane_gate_disabled_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", False)
    response = _classify_post(
        monkeypatch,
        license_ctx_factory=lambda: LicenseContext(
            status=LicenseStatus.MISSING,
            message="No active license in Redis",
        ),
        payload={"url": "https://example.com/", "method": "GET", "channel": "web"},
    )
    assert response.status_code == 200


def test_data_plane_gate_expired_returns_402(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", False)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE_DATA_PLANE", True)
    response = _classify_post(
        monkeypatch,
        license_ctx_factory=lambda: LicenseContext(
            status=LicenseStatus.EXPIRED,
            message="License expired",
        ),
        payload={"url": "https://example.com/", "method": "GET", "channel": "web"},
    )
    assert response.status_code == 402
    assert response.json()["detail"]["code"] == LicenseStatus.EXPIRED.value


@pytest.fixture(autouse=True)
def _clear_override() -> None:
    yield
    app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
