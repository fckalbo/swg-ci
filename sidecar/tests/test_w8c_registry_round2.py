"""W8C-4 round 2, item 3: the registry names the reads W8C-3 really built, with their real gates.

- ``top.users`` is measured through ``GET /api/dashboard/top-subjects`` (``soc_reader``), pseudonym
  codes only (spec R12/R21): the response never carries a department or a PC name next to a person.
- ``trend.traffic`` / ``trend.ai`` read the named charts ``GET /api/dashboard/trends/{chart}``; the route
  is ``console`` and the chart carries the widget's gate (checked in the handler).
- Internet / ``upstream`` is measured from the system-health probe (``upstream`` block of
  ``GET /api/dashboard/system-health``, any console session).
The generic "offered route == real gate" check is ``test_w8c_dashboard_registry.py``.
"""

from __future__ import annotations

import inspect
import json
import re
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity
from sidecar.app.dashboard import registry as reg


def _trends():
    from sidecar.app import dashboard_trends

    return dashboard_trends


def test_top_users_is_measured_through_top_subjects() -> None:
    w = reg.widget("top.users")
    assert w is not None
    assert w["notMeasured"] is None
    assert w["route"] == "GET /api/dashboard/top-subjects"
    assert w["gate"] == "soc_reader"
    assert "top.users" not in sum(reg.ROLE_DEFAULT_GAPS.values(), [])


@pytest.mark.parametrize(("wid", "chart"), [("trend.traffic", "traffic"), ("trend.ai", "ai_checked")])
def test_trend_widgets_name_the_w8c3_chart_and_its_gate(wid: str, chart: str) -> None:
    w = reg.widget(wid)
    assert w is not None and w["notMeasured"] is None
    assert w["route"] == f"GET /api/dashboard/trends/{chart}"
    spec = _trends().CHARTS[chart]
    assert w["gate"] == spec.gate
    assert w["source"] == spec.source


def test_upstream_is_measured_from_the_system_health_probe() -> None:
    up = next(h for h in reg.HEALTH_ITEMS if h["id"] == "upstream")
    assert up["notMeasured"] is None
    assert up["route"] == "GET /api/dashboard/system-health"
    assert up["gate"] == "session"
    from sidecar.app import metrics_api

    # The handler body in the module: the release line registers it through a wrapper
    # (stale_read.system_health_route), so read from its def to the next top-level statement.
    text = inspect.getsource(metrics_api)
    start = text.index("async def dashboard_system_health(")
    nxt = re.search(r"\n(?=@|async def |def |[A-Za-z_])", text[start + 1 :])
    block = text[start : start + 1 + nxt.start()] if nxt else text[start:]
    assert "collect_upstream_status" in block and '"upstream": upstream' in block


# ---------------------------------------------------------------- R12 / R21 on the real route


class _Cursor:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    async def to_list(self, length=None):
        return list(self._rows)


class _Coll:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    def aggregate(self, _pipeline, **_k):
        return _Cursor(self.rows)

    def find(self, *_a, **_k):  # pragma: no cover
        raise AssertionError("top-subjects must aggregate")


# Rows as a careless aggregate could return them: name, department and PC name beside the person.
_LEAKY_ROWS = [
    {"_id": "CORP\\nadia", "count": 7, "name": "PC-FIN-011", "department": "Finance", "source_hostname": "PC-FIN-011", "user_display": "Nadia B."},
    {"_id": "omar@corp.example", "count": 3, "name": "LAPTOP-HR-02", "department": "Human resources", "source_hostname": "LAPTOP-HR-02"},
]
_SECRETS = ("nadia", "Nadia", "CORP", "omar", "corp.example", "Finance", "Human resources", "PC-FIN", "LAPTOP-HR", "department", "hostname", "display")


@pytest.fixture
def leaky(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "TRAFFIC_RETENTION_DAYS", 30)
    monkeypatch.setattr(database_mod, "mongo_collection", _Coll(_LEAKY_ROWS))
    monkeypatch.setattr(config_mod, "JWT_SECRET_KEY", "unit-test-material-not-a-real-secret")
    try:
        _trends()._reset_caches()
    except AttributeError:
        pass


def _client(*roles: str) -> TestClient:
    app = FastAPI()
    app.include_router(_trends().router)
    ident = Identity(tenant_id="t-acme", user_id="u1", claims={}, roles=list(roles))
    app.dependency_overrides[get_admin_identity] = lambda: ident
    return TestClient(app)


@pytest.mark.parametrize("kind", ["user", "pc"])
def test_top_subjects_never_returns_a_department_or_pc_name_next_to_a_person(leaky, kind: str) -> None:
    r = _client("soc_analyst").get(f"/api/dashboard/top-subjects?by=blocks&kind={kind}&range=24h")
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"by", "kind", "range", "source", "items", "unattributed_blocks", "window_complete", "codes_valid_for", "as_of"}
    assert body["items"], body
    for item in body["items"]:
        assert set(item) == {"code", "count"}, item
    dumped = json.dumps(body)
    for secret in _SECRETS:
        assert secret not in dumped, secret
