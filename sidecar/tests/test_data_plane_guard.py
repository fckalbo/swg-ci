"""S1 / P1-05: the data-plane listener serves only the Windows agent surface."""

import asyncio
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app.data_plane_guard import DataPlaneGuard, data_plane_path_allowed


@pytest.mark.parametrize(
    ("method", "path", "allowed"),
    [
        ("POST", "/pilot/enroll", True),
        ("POST", "/pilot/heartbeat", True),
        ("GET", "/pilot/status", True),
        ("POST", "/pilot/dlp/events", True),
        ("GET", "/health", True),
        ("GET", "/admin/network/client-gateway", True),
        ("PUT", "/admin/network/client-gateway", False),
        ("GET", "/docs", False),
        ("GET", "/openapi.json", False),
        ("POST", "/api/auth/login", False),
        ("GET", "/admin/license/status", False),
        ("POST", "/classify", False),
        ("GET", "/pilotx", False),
        ("GET", "/healthz", False),
    ],
)
def test_allowlist(method: str, path: str, allowed: bool) -> None:
    assert data_plane_path_allowed(method, path) is allowed


def _run(guard: DataPlaneGuard, port: int, path: str, method: str = "GET") -> tuple[int, bool]:
    reached = {"inner": False}
    sent: list[dict] = []

    async def inner(scope, receive, send):
        reached["inner"] = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def send(msg):
        sent.append(msg)

    scope = {"type": "http", "method": method, "path": path, "server": ("172.18.0.5", port),
             "headers": [(b"host", b"127.0.0.1:8010")]}
    guard.app = inner
    asyncio.run(guard(scope, AsyncMock(), send))
    return sent[0]["status"], reached["inner"]


def test_data_port_refuses_admin_even_with_loopback_host_header(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    status, reached = _run(DataPlaneGuard(None), 8001, "/admin/license/status")
    assert (status, reached) == (404, False)


def test_data_port_passes_pilot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    assert _run(DataPlaneGuard(None), 8001, "/pilot/heartbeat", "POST") == (200, True)


def test_tls_port_8002_same_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    assert _run(DataPlaneGuard(None), 8002, "/pilot/heartbeat", "POST") == (200, True)
    status, reached = _run(DataPlaneGuard(None), 8002, "/admin/license/status")
    assert (status, reached) == (404, False)


def test_management_port_unrestricted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    assert _run(DataPlaneGuard(None), 8000, "/admin/license/status") == (200, True)


def test_guard_disabled_with_port_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 0)
    assert _run(DataPlaneGuard(None), 8001, "/docs") == (200, True)


def test_app_on_data_port_hides_docs_and_openapi(monkeypatch: pytest.MonkeyPatch) -> None:
    """Through the real app: TestClient's server port is 80, so treat 80 as the data port."""
    from sidecar.app import main as app_main
    from sidecar.tests.test_resilience import _patch_resilience_lifespan

    _patch_resilience_lifespan(monkeypatch)
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 80)
    with TestClient(app_main.app) as client:
        for path in ("/docs", "/openapi.json", "/admin/license/status"):
            assert client.get(path).status_code == 404, path
        assert client.post("/api/auth/login", json={}).status_code == 404
        # Agent surface is not refused by the guard (auth decides further down).
        assert client.get("/pilot/status").status_code != 404
