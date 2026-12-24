"""W9-4 ruling R3b item 3: the Admin UI update page shows the pre-check warnings.

``amastan update verify --json`` carries ``warnings`` (list of ``{key, msg}``; the directory does not
answer from SWG_MGMT_IP, or could not be checked); the host agent's verify route passes them
through; ``POST /api/update/verify`` returns them, text only, capped, so the page shows them before
Install is pressed. A warning never refuses: verify still answers 200.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sidecar.app import main as app_main
from sidecar.tests.test_logs_api import _mint_bearer
from sidecar.tests.test_update_upload_w4u_r3 import UPLOAD_ID, _FakeAgent, _wire, agent  # noqa: F401

WARN = {
    "key": "update.warnDirectoryFromMgmt",
    "msg": "After this update, company sign-in reaches your directory from the management address 192.0.2.10.",
}


def _verify(monkeypatch, tmp_path, agent_obj: _FakeAgent, reply: dict):
    _wire(monkeypatch, tmp_path)
    agent_obj.replies["/v1/update/verify"] = (200, reply)
    client = TestClient(app_main.app)
    token = _mint_bearer(monkeypatch, tmp_path, roles=["superadmin"])
    return client.post("/api/update/verify", headers={"Authorization": f"Bearer {token}"}, json={"upload_id": UPLOAD_ID})


def test_verify_returns_the_warnings(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:  # noqa: F811
    r = _verify(monkeypatch, tmp_path, agent, {"ok": True, "release_version": "r1.1.1", "warnings": [WARN]})
    assert r.status_code == 200, r.text
    assert r.json()["warnings"] == [WARN]


def test_verify_without_warnings_is_an_empty_list(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:  # noqa: F811
    r = _verify(monkeypatch, tmp_path, agent, {"ok": True, "release_version": "r1.1.1"})
    assert r.status_code == 200 and r.json()["warnings"] == []


@pytest.mark.parametrize(
    "warnings",
    [
        "not a list",
        [None, 5, "text", {"key": 3, "msg": "x"}, {"key": "k"}, {"msg": "m"}],
    ],
)
def test_malformed_warnings_are_dropped_not_echoed(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent, warnings) -> None:  # noqa: F811
    r = _verify(monkeypatch, tmp_path, agent, {"ok": True, "release_version": "r1.1.1", "warnings": warnings})
    assert r.status_code == 200 and r.json()["warnings"] == []


def test_warnings_are_capped(monkeypatch: pytest.MonkeyPatch, tmp_path, agent: _FakeAgent) -> None:  # noqa: F811
    many = [{"key": f"update.warn{i}", "msg": "m" * 2000} for i in range(30)]
    r = _verify(monkeypatch, tmp_path, agent, {"ok": True, "release_version": "r1.1.1", "warnings": many})
    out = r.json()["warnings"]
    assert len(out) == 10 and all(len(w["msg"]) <= 1000 and len(w["key"]) <= 100 for w in out)
