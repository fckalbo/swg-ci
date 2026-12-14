"""Unit tests for Triton v2 subset — mocked inference (no weights in CI)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch):
    import app.main as main

    monkeypatch.setattr(main.inference, "load_models", lambda: {"edge_ai": "READY", "heavy_ai": "READY"})
    monkeypatch.setattr(main.inference, "all_ready", lambda: True)
    monkeypatch.setattr(main.inference, "model_ready", lambda n: n in ("edge_ai", "heavy_ai"))
    monkeypatch.setattr(
        main.inference,
        "list_models",
        lambda: [{"name": "edge_ai", "state": "READY"}, {"name": "heavy_ai", "state": "READY"}],
    )
    monkeypatch.setattr(main.inference, "score", lambda name, text: 0.42 if name == "edge_ai" else 0.77)

    with TestClient(main.app) as c:
        yield c


def test_health_ready(client: TestClient) -> None:
    assert client.get("/v2/health/ready").status_code == 200
    assert client.get("/v2/health/live").status_code == 200


def test_models_ready(client: TestClient) -> None:
    assert client.get("/v2/models/edge_ai/ready").status_code == 200
    assert client.get("/v2/models/heavy_ai/ready").status_code == 200
    assert client.get("/v2/models/nope/ready").status_code == 404


def test_infer_edge_matches_classifier_shape(client: TestClient) -> None:
    payload = {
        "inputs": [
            {
                "name": "input",
                "shape": [1, 1],
                "datatype": "BYTES",
                "data": [["https://example.com/"]],
            }
        ]
    }
    r = client.post("/v2/models/edge_ai/infer", json=payload)
    assert r.status_code == 200
    body = r.json()
    assert body["outputs"][0]["data"][0] == pytest.approx(0.42)


def test_infer_heavy(client: TestClient) -> None:
    payload = {
        "inputs": [
            {
                "name": "input",
                "shape": [1, 1],
                "datatype": "BYTES",
                "data": [["page text about login"]],
            }
        ]
    }
    r = client.post("/v2/models/heavy_ai/infer", json=payload)
    assert r.status_code == 200
    assert r.json()["outputs"][0]["data"][0] == pytest.approx(0.77)


def test_ready_503_when_not_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.main as main

    monkeypatch.setattr(main.inference, "load_models", lambda: {})
    monkeypatch.setattr(main.inference, "all_ready", lambda: False)
    with TestClient(main.app) as c:
        assert c.get("/v2/health/ready").status_code == 503
