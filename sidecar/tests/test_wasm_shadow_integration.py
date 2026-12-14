"""Shadow mode E2E: Wasm JSON verdict compare headers drive sidecar mismatch metric (H7-26)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import classifier_metrics as metrics_mod
from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app.classifier_routes import _record_wasm_shadow_compare
from sidecar.tests.conftest import RSA_PUBLIC_KEY_PATH, mint_classify_token, patch_local_policy_lifespan


@pytest.mark.integration
def test_shadow_pipeline_mismatch_increments_metric() -> None:
    """Wasm block vs sidecar allow increments labeled mismatch counter."""
    before = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="allow"
    )._value.get()

    scope = {
        "type": "http",
        "headers": [
            (b"x-wasm-shadow-compare", b"1"),
            (b"x-wasm-local-verdict", b"block"),
        ],
    }
    _record_wasm_shadow_compare(Request(scope), {"verdict": "allow", "score": 0.1})

    after = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="allow"
    )._value.get()
    assert after == before + 1


@pytest.mark.integration
def test_shadow_pipeline_agreement_no_increment() -> None:
    """Matching Wasm local block and sidecar block verdict does not increment mismatch."""
    before = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="block"
    )._value.get()

    scope = {
        "type": "http",
        "headers": [
            (b"x-wasm-shadow-compare", b"1"),
            (b"x-wasm-local-verdict", b"block"),
        ],
    }
    _record_wasm_shadow_compare(Request(scope), {"verdict": "block", "score": 0.99})

    after = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="block"
    )._value.get()
    assert after == before


def test_shadow_classify_http_e2e(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """POST /classify with shadow headers exercises full sidecar path (unit-level E2E)."""
    patch_local_policy_lifespan(monkeypatch)
    monkeypatch.setattr(app_main.database, "init_redis", AsyncMock())
    monkeypatch.setattr(app_main.database, "init_mongo", AsyncMock())
    monkeypatch.setattr(classifier, "init_sentence_model", AsyncMock())
    monkeypatch.setattr(classifier, "init_milvus", AsyncMock())
    monkeypatch.setattr(classifier, "shutdown_milvus", AsyncMock())
    monkeypatch.setattr(app_main, "seed_data_if_empty", AsyncMock())
    monkeypatch.setattr(app_main.database, "sync_active_wildcard_bases", AsyncMock())
    monkeypatch.setattr(classifier.tracing, "init_tracing", lambda app: None)
    monkeypatch.setattr(app_main.database, "acquire_background_leader_lock", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=True))
    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "JWT_PUBLIC_KEY_PATH", str(tmp_path / "public.pem"))
    (tmp_path / "public.pem").write_text(RSA_PUBLIC_KEY_PATH.read_text())
    auth_mod._read_jwt_public_pem.cache_clear()

    before = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="allow"
    )._value.get()

    tok = mint_classify_token(tenant_id="global", sub="shadow-e2e", roles=[])
    with TestClient(app_main.app) as client:
        r = client.post(
            "/classify",
            json={"url": "https://shadow-e2e.example/", "method": "GET"},
            headers={
                "X-Wasm-Shadow-Compare": "1",
                "X-Wasm-Local-Verdict": "block",
                "Authorization": f"Bearer {tok}",
            },
        )
    assert r.status_code == 200
    assert r.json()["verdict"] == "allow"

    after = metrics_mod.swg_wasm_shadow_mismatch_total.labels(
        local_verdict="block", sidecar_verdict="allow"
    )._value.get()
    assert after == before + 1
