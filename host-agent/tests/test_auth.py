"""UDS bearer token authentication for host-agent."""

import pytest
from fastapi.testclient import TestClient

from swg_host_agent.app import app
from swg_host_agent.auth import TOKEN_HEADER


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def test_health_without_token_when_unconfigured(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SWG_HOST_AGENT_TOKEN", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("SWG_ENVIRONMENT", raising=False)
    monkeypatch.delenv("SWG_HOST_AGENT_REQUIRE_TOKEN", raising=False)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_production_requires_token_even_when_unset(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SWG_HOST_AGENT_TOKEN", raising=False)
    monkeypatch.setenv("ENVIRONMENT", "production")
    resp = client.get("/health")
    assert resp.status_code == 401


def test_rejects_missing_token_when_configured(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_HOST_AGENT_TOKEN", "secret-token")
    resp = client.get("/health")
    assert resp.status_code == 401
    assert resp.json()["detail"] == "host agent token required"


def test_accepts_matching_token(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_HOST_AGENT_TOKEN", "secret-token")
    resp = client.get("/health", headers={TOKEN_HEADER: "secret-token"})
    assert resp.status_code == 200


def test_rejects_wrong_token(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_HOST_AGENT_TOKEN", "secret-token")
    resp = client.get("/health", headers={TOKEN_HEADER: "wrong"})
    assert resp.status_code == 401
