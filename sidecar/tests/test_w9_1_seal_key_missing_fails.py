"""W9-1: the conftest seal-key fallback is test-only; product code fails loudly on a missing key.

conftest.py gives SIEM sealing the repo's test RSA key when a test does not point
JWT_PRIVATE_KEY_PATH at a file. These tests put the product ``_jwt_key_path`` back and prove that
a configured key path that does not exist raises on seal and on open, and that a PUT which must
seal a secret fails instead of storing it in clear.
"""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.integrations import log_export
from sidecar.tests.test_admin_routes_coverage import PolicyRedis, _audit_setup
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps

KEY = "swg:integrations:log_export"
URL = "https://siem.example/ingest/tok-ZZZ999"


@pytest.fixture
def product_key_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    real = getattr(log_export._jwt_key_path, "product", None)
    assert real is not None, "conftest no longer exposes the product _jwt_key_path"
    monkeypatch.setattr(log_export, "_jwt_key_path", real)
    missing = tmp_path / "no-such-dir" / "private.pem"
    monkeypatch.setattr(config_mod, "JWT_PRIVATE_KEY_PATH", str(missing))
    return missing


def test_the_fallback_lives_in_tests_only() -> None:
    src = inspect.getsource(log_export)
    assert "private.pem.example" not in src and "RSA_PRIVATE_KEY_PATH" not in src
    assert "def _jwt_key_path" in src


def test_a_missing_configured_key_raises_on_seal_and_open(product_key_path: Path) -> None:
    assert not product_key_path.exists()
    assert log_export._jwt_key_path() == product_key_path
    with pytest.raises(OSError):
        log_export.seal_secret("secret", "webhook_url")
    # open_secret names one failure (ValueError) for every cause; the cause is the missing key.
    with pytest.raises(ValueError) as exc:
        log_export.open_secret(log_export.ENC_PREFIX + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "webhook_url")
    assert isinstance(exc.value.__cause__, OSError)


def test_a_put_that_must_seal_fails_and_stores_nothing_in_clear(
    product_key_path: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_lifespan_deps(monkeypatch)
    redis = PolicyRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    _audit_setup(monkeypatch)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["admin"])
    with TestClient(app_main.app, raise_server_exceptions=False) as client:
        r = client.put(
            "/admin/integrations/log-export",
            json={"enabled": True, "destination_type": "webhook", "webhook_url": URL},
            headers={"Authorization": f"Bearer {tok}"},
        )
    assert r.status_code >= 500, r.text
    assert URL not in r.text
    stored = redis.kv.get(KEY)
    assert stored is None or URL not in json.dumps(json.loads(stored))
