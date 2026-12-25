"""Admin UI scheme + HTTP hatch apply (no live compose)."""

from __future__ import annotations

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from swg_host_agent import admin_ui_ops
from swg_host_agent.app import app


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def _stub_status(**overrides):
    base = {
        "scheme": "http",
        "https_serving": False,
        "https_url": "https://192.0.2.10:8443/",
        "http_url": "http://192.0.2.10:8080/",
        "http_mode": "login",
        "hatch_expires_at": None,
        "hatch_hours_min": 0.25,
        "hatch_hours_max": 24.0,
        "cert": {"present": False, "days_left": None, "source": "missing", "health": "missing"},
        "updated_at": None,
        "apply_via": "runtime.env / apply-admin-ui-scheme.sh",
    }
    base.update(overrides)
    return base


def test_rejects_permanent_http(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SWG_HOST_AGENT_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("SWG_MGMT_IP", "192.0.2.10")
    monkeypatch.setattr(admin_ui_ops, "STATE_DIR", tmp_path)
    monkeypatch.setattr(admin_ui_ops, "STATE_FILE", tmp_path / "admin_ui_scheme.json")
    monkeypatch.setattr(admin_ui_ops, "get_status", lambda restore_expired_hatch=True: _stub_status())
    with pytest.raises(ValueError, match="timed hatch"):
        admin_ui_ops.set_scheme(scheme="http", confirm=True)


def test_https_requires_confirm(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(admin_ui_ops, "STATE_DIR", tmp_path)
    monkeypatch.setattr(admin_ui_ops, "STATE_FILE", tmp_path / "admin_ui_scheme.json")
    monkeypatch.setattr(admin_ui_ops, "get_status", lambda restore_expired_hatch=True: _stub_status())
    with pytest.raises(ValueError, match="confirm=true"):
        admin_ui_ops.set_scheme(scheme="https")


def test_https_rolls_back_when_not_serving(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(admin_ui_ops, "STATE_DIR", tmp_path)
    monkeypatch.setattr(admin_ui_ops, "STATE_FILE", tmp_path / "admin_ui_scheme.json")
    monkeypatch.setattr(admin_ui_ops, "AUDIT_LOG", tmp_path / "audit.log")
    calls: list[tuple[str, str | None]] = []

    def _apply(scheme: str, hatch_until: str | None) -> None:
        calls.append((scheme, hatch_until))

    monkeypatch.setattr(admin_ui_ops, "_run_apply", _apply)
    statuses = [
        _stub_status(scheme="http", https_serving=False),
        _stub_status(scheme="https", https_serving=False),
        _stub_status(scheme="http", https_serving=False),
    ]

    def _status(*, restore_expired_hatch: bool = True):
        return statuses.pop(0)

    monkeypatch.setattr(admin_ui_ops, "get_status", _status)
    out = admin_ui_ops.set_scheme(scheme="https", confirm=True)
    assert out["ok"] is False
    assert "not serving" in out["error"]
    assert calls == [("https", None), ("http", None)]
    assert out["scheme"] == "http"


def test_hatch_hours_bounds(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(admin_ui_ops, "get_status", lambda restore_expired_hatch=True: _stub_status(scheme="https"))
    with pytest.raises(ValueError, match="hatch_hours"):
        admin_ui_ops.set_scheme(hatch_hours=0.1)
    with pytest.raises(ValueError, match="hatch_hours"):
        admin_ui_ops.set_scheme(hatch_hours=48)


def test_hatch_applies_and_expiry_restores(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(admin_ui_ops, "STATE_DIR", tmp_path)
    monkeypatch.setattr(admin_ui_ops, "STATE_FILE", tmp_path / "admin_ui_scheme.json")
    monkeypatch.setattr(admin_ui_ops, "AUDIT_LOG", tmp_path / "audit.log")
    # W9-SEC1 R2: the agent reads no AMASTAN_RUNTIME_ENV_FORCE; the test points the module at its file.
    monkeypatch.setattr(admin_ui_ops, "_runtime_env_files", lambda: [tmp_path / "runtime.env"])
    (tmp_path / "runtime.env").write_text(
        "ADMIN_UI_SCHEME=https\nSWG_MGMT_IP=192.0.2.10\nSWG_DATA_IP=192.0.2.11\n",
        encoding="utf-8",
    )
    applies: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        admin_ui_ops,
        "_run_apply",
        lambda scheme, hatch: applies.append((scheme, hatch)),
    )
    monkeypatch.setattr(admin_ui_ops, "probe_https_serving", lambda host=None, timeout=3.0: True)
    monkeypatch.setattr(
        admin_ui_ops,
        "_cert_readiness",
        lambda: {"present": True, "days_left": 80.0, "source": "ca-issued", "health": "healthy"},
    )

    out = admin_ui_ops.set_scheme(hatch_hours=2.0)
    assert out["ok"] is True
    assert out["scheme"] == "https"
    assert out["hatch_expires_at"]
    assert applies[0][0] == "https"
    assert applies[0][1]

    expired = admin_ui_ops._now().replace(year=1999).isoformat().replace("+00:00", "Z")
    admin_ui_ops._write_state({"scheme": "https", "hatch_expires_at": expired, "updated_at": expired})
    status = admin_ui_ops.get_status(restore_expired_hatch=True)
    assert status["hatch_expires_at"] is None
    assert applies[-1] == ("https", None)


def test_http_routes(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SWG_HOST_AGENT_TOKEN", raising=False)
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.setattr(admin_ui_ops, "get_status", lambda restore_expired_hatch=True: _stub_status())
    assert client.get("/v1/admin-ui/status").status_code == 200
    monkeypatch.setattr(
        admin_ui_ops,
        "set_scheme",
        lambda **kwargs: {**_stub_status(scheme="https", https_serving=True), "ok": True},
    )
    resp = client.put("/v1/admin-ui/scheme", json={"scheme": "https", "confirm": True})
    assert resp.status_code == 200
    assert resp.json()["ok"] is True
    monkeypatch.setattr(
        admin_ui_ops,
        "set_scheme",
        lambda **kwargs: (_ for _ in ()).throw(ValueError("HTTP is a timed hatch")),
    )
    bad = client.put("/v1/admin-ui/scheme", json={"scheme": "http"})
    assert bad.status_code == 400
