"""S-2 Option A: observe-only JWT counters; strict 403 only when enabled."""

import asyncio
import base64
import json
from unittest.mock import AsyncMock

import pytest

from sidecar.app import config as config_mod
from sidecar.app.enrol_jwt_guard import EnrolJwtGuard, enrol_http_always_allowed


def _jwt(device_id: str) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"device_id": device_id, "sub": device_id}).encode()).rstrip(b"=").decode()
    return f"aaa.{payload}.sig"


def _run(guard: EnrolJwtGuard, port: int, path: str, method: str = "GET", token: str | None = None) -> tuple[int, bool]:
    reached = {"inner": False}
    sent: list[dict] = []

    async def inner(scope, receive, send):
        reached["inner"] = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def send(msg):
        sent.append(msg)

    headers = [(b"host", b"127.0.0.1:8010")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "server": ("172.18.0.5", port),
        "headers": headers,
    }
    guard.app = inner
    asyncio.run(guard(scope, AsyncMock(), send))
    return sent[0]["status"], reached["inner"]


def test_enrol_and_health_always_allowed() -> None:
    assert enrol_http_always_allowed("/pilot/enroll")
    assert enrol_http_always_allowed("/health")
    assert not enrol_http_always_allowed("/pilot/refresh")


def test_observe_only_never_403_on_8001(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", False)
    token = _jwt("dev-1")
    for path in ("/pilot/refresh", "/pilot/dlp/events", "/pilot/desired-state", "/pilot/heartbeat"):
        assert _run(EnrolJwtGuard(None), 8001, path, "POST", token) == (200, True)


def test_observe_only_8002_full_pilot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", False)
    assert _run(EnrolJwtGuard(None), 8002, "/pilot/heartbeat", "POST", _jwt("dev-1")) == (200, True)


def test_strict_403_on_8001_without_valve(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", True)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset())
    status, reached = _run(EnrolJwtGuard(None), 8001, "/pilot/heartbeat", "POST", _jwt("dev-1"))
    assert (status, reached) == (403, False)


def test_strict_valve_allows_listed_device(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", True)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset({"dev-valve"}))
    assert _run(EnrolJwtGuard(None), 8001, "/pilot/refresh", "POST", _jwt("dev-valve")) == (200, True)
    status, reached = _run(EnrolJwtGuard(None), 8001, "/pilot/refresh", "POST", _jwt("other"))
    assert (status, reached) == (403, False)


def test_strict_still_allows_enroll_and_health(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", True)
    assert _run(EnrolJwtGuard(None), 8001, "/pilot/enroll", "POST", _jwt("dev-1")) == (200, True)
    assert _run(EnrolJwtGuard(None), 8001, "/health", "GET") == (200, True)
    assert _run(EnrolJwtGuard(None), 8001, "/health", "HEAD") == (200, True)


def test_stolen_jwt_cannot_open_valve(monkeypatch: pytest.MonkeyPatch) -> None:
    """P2: presenting a JWT on 8001 does not add the device to the valve list."""
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", True)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset())
    token = _jwt("attacker")
    assert _run(EnrolJwtGuard(None), 8001, "/pilot/heartbeat", "POST", token) == (403, False)
    assert "attacker" not in config_mod.PILOT_HTTP_VALVE_DEVICES
    assert _run(EnrolJwtGuard(None), 8001, "/pilot/refresh", "POST", token) == (403, False)


# ---------- W1-E: strict on by default; :8001 serves enrol + bootstrap only ----------


@pytest.mark.parametrize("raw", ["", "1", "true", "yes", "TRUE", " 1 ", "garbage"])
def test_strict_parse_defaults_on(raw: str) -> None:
    """Unset or anything other than 0/false/no means strict (fail closed)."""
    assert config_mod._pilot_http_strict(raw) is True


@pytest.mark.parametrize("raw", ["0", "false", "no", "FALSE", " No "])
def test_strict_parse_break_glass_off(raw: str) -> None:
    assert config_mod._pilot_http_strict(raw) is False


def _strict_8001(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SIDECAR_DATA_PLANE_PORT", 8001)
    monkeypatch.setattr(config_mod, "SIDECAR_PILOT_TLS_PORT", 8002)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", True)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset())


def test_strict_8001_bootstrap_get_and_ack_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    _strict_8001(monkeypatch)
    token = _jwt("dev-1")
    assert _run(EnrolJwtGuard(None), 8001, "/pilot/desired-state", "GET", token) == (200, True)
    assert _run(EnrolJwtGuard(None), 8001, "/pilot/desired-state/ack", "POST", token) == (200, True)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/pilot/heartbeat"),
        ("POST", "/pilot/refresh"),
        ("GET", "/pilot/status"),
        ("POST", "/pilot/software/request"),
        ("GET", "/pilot/packages/chrome/131.0"),
        ("GET", "/pilot/dlp/policy"),
        ("POST", "/pilot/dlp/events"),
        ("POST", "/pilot/dlp/justify"),
        ("POST", "/pilot/dlp/decision-outcomes"),
        # Bootstrap is method-exact: no write on desired-state, no read on ack.
        ("POST", "/pilot/desired-state"),
        ("GET", "/pilot/desired-state/ack"),
        ("GET", "/pilot/desired-state/extra"),
    ],
)
def test_strict_8001_device_paths_refused_with_token(
    monkeypatch: pytest.MonkeyPatch, method: str, path: str
) -> None:
    _strict_8001(monkeypatch)
    assert _run(EnrolJwtGuard(None), 8001, path, method, _jwt("dev-1")) == (403, False)


def test_strict_8001_device_paths_refused_without_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed: a /pilot/ route outside the allowlist is refused even without a Bearer."""
    _strict_8001(monkeypatch)
    for method, path in (("POST", "/pilot/heartbeat"), ("GET", "/pilot/status"), ("GET", "/pilot/new-thing")):
        assert _run(EnrolJwtGuard(None), 8001, path, method) == (403, False)
    assert _run(EnrolJwtGuard(None), 8001, "/pilot/enroll", "POST") == (200, True)
    assert _run(EnrolJwtGuard(None), 8001, "/pilot/desired-state", "GET") == (200, True)


def test_strict_8002_unaffected(monkeypatch: pytest.MonkeyPatch) -> None:
    _strict_8001(monkeypatch)
    token = _jwt("dev-1")
    for method, path in (
        ("POST", "/pilot/heartbeat"),
        ("POST", "/pilot/refresh"),
        ("GET", "/pilot/status"),
        ("POST", "/pilot/software/request"),
        ("GET", "/pilot/packages/chrome/131.0"),
        ("POST", "/pilot/dlp/events"),
        ("GET", "/pilot/desired-state"),
    ):
        assert _run(EnrolJwtGuard(None), 8002, path, method, token) == (200, True)


def test_strict_off_restores_observe_only(monkeypatch: pytest.MonkeyPatch) -> None:
    _strict_8001(monkeypatch)
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", config_mod._pilot_http_strict("0"))
    token = _jwt("dev-1")
    for method, path in (("POST", "/pilot/heartbeat"), ("GET", "/pilot/status"), ("POST", "/pilot/dlp/events")):
        assert _run(EnrolJwtGuard(None), 8001, path, method, token) == (200, True)


# ---------- Fix round 2 ----------


@pytest.mark.parametrize(
    ("method", "path"),
    [("HEAD", "/pilot/desired-state"), ("GET", "/pilot/desired-state/"), ("POST", "/pilot/desired-state/ack/")],
)
def test_strict_8001_bootstrap_is_exact(monkeypatch: pytest.MonkeyPatch, method: str, path: str) -> None:
    _strict_8001(monkeypatch)
    assert _run(EnrolJwtGuard(None), 8001, path, method, _jwt("dev-1")) == (403, False)


def _run_ws(guard: EnrolJwtGuard, port: int, path: str, token: str | None = None) -> tuple[list[dict], bool]:
    reached = {"inner": False}
    sent: list[dict] = []

    async def inner(scope, receive, send):
        reached["inner"] = True
        await send({"type": "websocket.accept"})

    async def receive():
        return {"type": "websocket.connect"}

    async def send(msg):
        sent.append(msg)

    headers = [(b"host", b"127.0.0.1:8010")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode()))
    scope = {"type": "websocket", "path": path, "server": ("172.18.0.5", port), "headers": headers}
    guard.app = inner
    asyncio.run(guard(scope, receive, send))
    return sent, reached["inner"]


def test_strict_8001_refuses_websocket(monkeypatch: pytest.MonkeyPatch) -> None:
    """P3-3: no WebSocket route is on the strict 8001 allowlist; a future one is refused, token or not."""
    _strict_8001(monkeypatch)
    for path in ("/pilot/ws", "/pilot/desired-state", "/health"):
        for token in (None, _jwt("dev-1")):
            sent, reached = _run_ws(EnrolJwtGuard(None), 8001, path, token)
            assert reached is False
            assert sent and sent[0]["type"] == "websocket.close"
    monkeypatch.setattr(config_mod, "PILOT_HTTP_VALVE_DEVICES", frozenset({"dev-valve"}))
    _, reached = _run_ws(EnrolJwtGuard(None), 8001, "/pilot/ws", _jwt("dev-valve"))
    assert reached is True


def test_websocket_8002_and_strict_off_unaffected(monkeypatch: pytest.MonkeyPatch) -> None:
    _strict_8001(monkeypatch)
    assert _run_ws(EnrolJwtGuard(None), 8002, "/pilot/ws", _jwt("dev-1"))[1] is True
    monkeypatch.setattr(config_mod, "PILOT_HTTP_STRICT", False)
    assert _run_ws(EnrolJwtGuard(None), 8001, "/pilot/ws", _jwt("dev-1"))[1] is True
