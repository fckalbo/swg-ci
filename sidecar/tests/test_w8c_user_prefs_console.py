"""W8C-2 item 1: /api/user/preferences opens to every console role (spec §5.1-§5.2 items 1-2).

Gate ``console`` (soc_analyst and helpdesk could not even save their theme), anonymous / empty
user ids refused (every subject-less session would share one row), ``metric_cards`` accepted and
ignored for one release and stripped on read (nothing reads it).
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import database as database_mod
from sidecar.app import user_prefs as prefs_mod
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity


class _Prefs:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    async def find_one(self, flt: dict[str, Any]):
        doc = self.docs.get(flt.get("username"))
        return dict(doc) if doc is not None else None

    async def update_one(self, flt: dict[str, Any], upd: dict[str, Any], upsert: bool = False):
        k = flt["username"]
        cur = dict(self.docs.get(k) or {})
        cur.update(upd.get("$set") or {})
        self.docs[k] = cur


@pytest.fixture
def prefs(monkeypatch: pytest.MonkeyPatch) -> _Prefs:
    coll = _Prefs()
    monkeypatch.setattr(database_mod, "user_preferences_collection", coll)
    return coll


def _client(roles: list[str], user_id: str = "alice") -> TestClient:
    principal = Identity(tenant_id="global", user_id=user_id, claims={}, roles=roles)
    app = FastAPI()
    app.include_router(prefs_mod.router)
    app.dependency_overrides[get_admin_identity] = lambda: principal
    return TestClient(app)


@pytest.mark.parametrize("role", ["soc_analyst", "helpdesk", "auditor", "policy_editor", "admin"])
def test_preferences_open_to_every_console_role(prefs: _Prefs, role: str) -> None:
    c = _client([role])
    assert c.get("/api/user/preferences").status_code == 200
    r = c.put("/api/user/preferences", json={"theme": "dark", "locale": "fr-FR"})
    assert r.status_code == 200, r.text
    assert prefs.docs["alice"]["preferences"]["theme"] == "dark"


def test_preferences_refuse_non_console_role(prefs: _Prefs) -> None:
    c = _client(["viewer"])
    assert c.get("/api/user/preferences").status_code == 403
    assert c.put("/api/user/preferences", json={"theme": "dark"}).status_code == 403


@pytest.mark.parametrize("uid", ["", "anonymous"])
def test_preferences_refuse_anonymous_user_id(prefs: _Prefs, uid: str) -> None:
    c = _client(["admin"], user_id=uid)
    assert c.get("/api/user/preferences").status_code == 403
    assert c.put("/api/user/preferences", json={"theme": "dark"}).status_code == 403
    assert prefs.docs == {}


def test_metric_cards_accepted_ignored_and_stripped(prefs: _Prefs) -> None:
    prefs.docs["alice"] = {
        "username": "alice",
        "preferences": {"theme": "dark", "metric_cards": {"total_requests": False}},
    }
    c = _client(["auditor"])
    g = c.get("/api/user/preferences")
    assert g.status_code == 200
    assert "metric_cards" not in g.json()["preferences"]
    assert g.json()["preferences"]["theme"] == "dark"
    p = c.put("/api/user/preferences", json={"metric_cards": {"total_requests": True}, "theme": "light"})
    assert p.status_code == 200, p.text
    assert "metric_cards" not in p.json()["preferences"]
    assert "metric_cards" not in prefs.docs["alice"]["preferences"]
    assert prefs.docs["alice"]["preferences"]["theme"] == "light"
