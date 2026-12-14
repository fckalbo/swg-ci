"""Classifier HTTP contract tests (focused cases not covered elsewhere)."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import main as app_main
from sidecar.tests.test_classify_branches import _mock_policy_batch, _override_identity, _patch_lifespan


def test_classify_block_verdict_includes_block_html(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """Blocked URLs must return escaped interactive appeal HTML for the Wasm filter."""
    _patch_lifespan(monkeypatch)
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _override_identity
    _mock_policy_batch(monkeypatch, blocklisted=True)
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    url = "https://blocked.example.com/some/path?x=1"
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": url, "method": "GET"})
    assert r.status_code == 200
    data = r.json()
    assert data.get("verdict") == "block"
    assert data.get("reason") == "blocklisted"
    html = data.get("block_html")
    assert isinstance(html, str) and len(html) > 100
    assert "Submit appeal" in html
    assert "Request a review" in html
    assert url in html or "blocked.example.com" in html
    assert html.lower().count("<script>") == 1  # the page's own remote-browser button script only
