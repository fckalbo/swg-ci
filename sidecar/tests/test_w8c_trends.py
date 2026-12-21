"""W8C-3: named trend charts and the retention this appliance really keeps (spec §4.1, R8, R15-R17, R23-R26).

- ``GET /api/dashboard/trends/meta``: per chart, its source, the ranges it can show and why the others
  cannot. Prometheus retention is read from the running Prometheus, activity retention from the
  retention settings; nothing is hard-coded.
- ``GET /api/dashboard/trends/{chart}?range=``: named charts only. The PromQL is chosen on the server;
  the client cannot send a query. Each chart has its own role gate.
- Verdict totals and blocks come from the database (Prometheus misses edge decisions, B5).
"""

from __future__ import annotations

import math
import time
from datetime import datetime, timezone
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sidecar.app import classifier as classifier_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity


def _trends():
    from sidecar.app import dashboard_trends

    return dashboard_trends


class _Resp:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload


class FakeProm:
    """Prometheus HTTP API double: records every call, answers by path."""

    def __init__(
        self,
        *,
        runtime_retention: str | None = "7d",
        flags_retention: str | None = None,
        matrix: dict[str, list[list[Any]]] | None = None,
    ) -> None:
        self.runtime_retention = runtime_retention
        self.flags_retention = flags_retention
        self.matrix = matrix or {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def get(self, url: str, params: dict[str, Any] | None = None, timeout: float | None = None):
        self.calls.append((url, dict(params or {})))
        if url.endswith("/api/v1/status/runtimeinfo"):
            if self.runtime_retention is None:
                return _Resp(404, {})
            return _Resp(200, {"status": "success", "data": {"storageRetention": self.runtime_retention}})
        if url.endswith("/api/v1/status/flags"):
            if self.flags_retention is None:
                return _Resp(404, {})
            return _Resp(
                200, {"status": "success", "data": {"storage.tsdb.retention.time": self.flags_retention}}
            )
        if url.endswith("/api/v1/query_range"):
            q = str((params or {}).get("query") or "")
            for key, values in self.matrix.items():
                if key in q:
                    return _Resp(
                        200,
                        {"status": "success", "data": {"resultType": "matrix", "result": [{"values": values}]}},
                    )
            return _Resp(200, {"status": "success", "data": {"resultType": "matrix", "result": []}})
        return _Resp(404, {})

    def paths(self) -> list[str]:
        return [u for u, _ in self.calls]


class _AggCursor:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    async def to_list(self, length=None):
        return list(self._rows)


class FakeColl:
    """Mongo ``requests`` double: records aggregate pipelines; ``find`` is not allowed."""

    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        self.rows = rows or []
        self.pipelines: list[list[dict[str, Any]]] = []

    def aggregate(self, pipeline, **_k):
        self.pipelines.append(pipeline)
        return _AggCursor(self.rows)

    def find(self, *_a, **_k):  # pragma: no cover - the fix must not sample with find()
        raise AssertionError("trends must aggregate, not find()")


def _ident(*roles: str) -> Identity:
    return Identity(tenant_id="t-acme", user_id="u1", claims={}, roles=list(roles))


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "TRAFFIC_RETENTION_DAYS", 30)
    try:
        _trends()._reset_caches()
    except ImportError:
        pass
    yield
    try:
        _trends()._reset_caches()
    except ImportError:
        pass


def _client(identity: Identity) -> TestClient:
    app = FastAPI()
    app.include_router(_trends().router)
    app.dependency_overrides[get_admin_identity] = lambda: identity
    return TestClient(app)


def _hour_floor(ts: float) -> int:
    return int(ts // 3600 * 3600)


# ---------------------------------------------------------------- trends/meta


def test_meta_reads_prometheus_retention_from_the_running_box(monkeypatch: pytest.MonkeyPatch) -> None:
    prom = FakeProm(runtime_retention="7d")
    monkeypatch.setattr(classifier_mod, "http_client", prom)
    r = _client(_ident("auditor")).get("/api/dashboard/trends/meta")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["prometheus"]["reachable"] is True
    assert body["prometheus"]["retention"] == "7d"
    assert body["prometheus"]["retention_seconds"] == 7 * 86400
    assert body["database"]["activity_retention_days"] == 30
    charts = {c["id"]: c for c in body["charts"]}
    # R17 / R25: AI time has no daily roll-up: 30 d / 90 d are disabled with "kept 7d only".
    ai_time = charts["ai_time"]
    assert ai_time["source"] == "prometheus"
    assert ai_time["ranges"]["7d"]["available"] is True
    assert ai_time["ranges"]["30d"]["available"] is False
    assert ai_time["ranges"]["30d"]["reason"] == "prometheus_retention"
    assert ai_time["ranges"]["30d"]["kept"] == "7d"
    assert ai_time["ranges"]["90d"]["available"] is False


def test_meta_standard_retention_15d_is_read_not_assumed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm(runtime_retention="15d"))
    body = _client(_ident("auditor")).get("/api/dashboard/trends/meta").json()
    assert body["prometheus"]["retention"] == "15d"
    ai_time = {c["id"]: c for c in body["charts"]}["ai_time"]
    assert ai_time["ranges"]["7d"]["available"] is True
    assert ai_time["ranges"]["30d"]["available"] is False
    assert ai_time["ranges"]["30d"]["kept"] == "15d"


def test_meta_falls_back_to_flags_when_runtimeinfo_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm(runtime_retention=None, flags_retention="7d"))
    body = _client(_ident("auditor")).get("/api/dashboard/trends/meta").json()
    assert body["prometheus"]["retention"] == "7d"
    assert body["prometheus"]["retention_seconds"] == 7 * 86400


def test_meta_unknown_prometheus_retention_allows_only_1h(monkeypatch: pytest.MonkeyPatch) -> None:
    """Size-only retention (no duration anywhere): only the 1h range is offered, the rest say why."""
    prom = FakeProm(runtime_retention="1GiB", flags_retention="0s")
    monkeypatch.setattr(classifier_mod, "http_client", prom)
    c = _client(_ident("auditor"))
    body = c.get("/api/dashboard/trends/meta").json()
    assert body["prometheus"]["reachable"] is True
    assert body["prometheus"]["retention"] is None
    ranges = {c_["id"]: c_ for c_ in body["charts"]}["ai_time"]["ranges"]
    assert ranges["1h"]["available"] is True
    for rng in ("24h", "7d", "30d", "90d"):
        assert ranges[rng]["available"] is False, rng
        assert ranges[rng]["reason"] == "prometheus_retention_unknown", rng
    r = c.get("/api/dashboard/trends/ai_time?range=24h")
    assert r.status_code == 422
    assert r.json()["detail"]["reason"] == "prometheus_retention_unknown"
    assert c.get("/api/dashboard/trends/ai_time?range=1h").status_code == 200


def test_meta_unreachable_prometheus_disables_prometheus_ranges_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", None)
    body = _client(_ident("auditor")).get("/api/dashboard/trends/meta").json()
    assert body["prometheus"]["reachable"] is False
    assert body["prometheus"]["retention"] is None
    charts = {c["id"]: c for c in body["charts"]}
    for rng, info in charts["ai_checked"]["ranges"].items():
        assert info["available"] is False, rng
        assert info["reason"] == "prometheus_unreachable"
    assert charts["traffic"]["ranges"]["24h"]["available"] is True


def test_meta_database_charts_use_activity_retention(monkeypatch: pytest.MonkeyPatch) -> None:
    """R8 / R16 / R26: traffic and blocks come from the database; 30 d via the daily roll-up; 90 d only
    when activity rows are kept that long."""
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm())
    body = _client(_ident("auditor")).get("/api/dashboard/trends/meta").json()
    charts = {c["id"]: c for c in body["charts"]}
    for cid in ("traffic", "blocks_by_reason", "ai_outcomes"):
        assert charts[cid]["source"] == "database", cid
        assert charts[cid]["ranges"]["24h"]["available"] is True
        assert charts[cid]["ranges"]["30d"]["available"] is True
        assert charts[cid]["ranges"]["30d"]["bucket_seconds"] == 86400
        assert charts[cid]["ranges"]["90d"]["available"] is False
        assert charts[cid]["ranges"]["90d"]["reason"] == "database_retention"
        assert charts[cid]["ranges"]["90d"]["kept"] == "30d"
    assert charts["ai_checked"]["source"] == "prometheus"

    monkeypatch.setattr(config_mod, "TRAFFIC_RETENTION_DAYS", 120)
    _trends()._reset_caches()
    body = _client(_ident("auditor")).get("/api/dashboard/trends/meta").json()
    charts = {c["id"]: c for c in body["charts"]}
    assert charts["traffic"]["ranges"]["90d"]["available"] is True


def test_meta_lists_what_is_not_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm())
    body = _client(_ident("auditor")).get("/api/dashboard/trends/meta").json()
    ids = {item["id"] for item in body["not_recorded"]}
    assert {"request_step_latency", "bytes_sent", "visit_category", "ai_check_time_daily"} <= ids
    chart_ids = {c["id"] for c in body["charts"]}
    assert "request_step_latency" not in chart_ids


def test_meta_is_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    prom = FakeProm()
    monkeypatch.setattr(classifier_mod, "http_client", prom)
    c = _client(_ident("auditor"))
    c.get("/api/dashboard/trends/meta")
    c.get("/api/dashboard/trends/meta")
    assert sum(1 for p in prom.paths() if p.endswith("/status/runtimeinfo")) == 1


def test_meta_lists_only_charts_the_role_may_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm())
    for role in ("helpdesk", "soc_analyst"):
        r = _client(_ident(role)).get("/api/dashboard/trends/meta")
        assert r.status_code == 200, role
        assert r.json()["charts"] == [], role
    assert _client(_ident()).get("/api/dashboard/trends/meta").status_code == 403


# ---------------------------------------------------------------- trends/{chart}


def test_unknown_chart_and_bad_range(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm())
    monkeypatch.setattr(database_mod, "mongo_collection", FakeColl())
    c = _client(_ident("auditor"))
    assert c.get("/api/dashboard/trends/latency?range=24h").status_code == 404
    assert c.get("/api/dashboard/trends/traffic?range=2d").status_code == 422


def test_chart_role_gate_is_server_side(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm())
    monkeypatch.setattr(database_mod, "mongo_collection", FakeColl())
    for role in ("helpdesk", "soc_analyst"):
        for chart in ("traffic", "blocks_by_reason", "ai_checked", "ai_outcomes", "ai_time"):
            r = _client(_ident(role)).get(f"/api/dashboard/trends/{chart}?range=24h")
            assert r.status_code == 403, (role, chart)
    assert _client(_ident("auditor")).get("/api/dashboard/trends/traffic?range=24h").status_code == 200


def test_traffic_comes_from_the_database_hourly(monkeypatch: pytest.MonkeyPatch) -> None:
    prom = FakeProm()
    monkeypatch.setattr(classifier_mod, "http_client", prom)
    now = time.time()
    h2 = datetime.fromtimestamp(_hour_floor(now) - 2 * 3600, tz=timezone.utc).replace(tzinfo=None)
    coll = FakeColl(
        [
            {"_id": {"t": h2, "k": "allowed"}, "count": 5},
            {"_id": {"t": h2, "k": "blocked"}, "count": 2},
        ]
    )
    monkeypatch.setattr(database_mod, "mongo_collection", coll)
    r = _client(_ident("auditor")).get("/api/dashboard/trends/traffic?range=24h")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["chart"] == "traffic"
    assert body["source"] == "database"
    assert body["bucket_seconds"] == 3600
    assert body["available"] is True
    series = {s["id"]: s for s in body["series"]}
    assert set(series) == {"allowed", "blocked", "opened_safely", "warned"}
    assert len(series["allowed"]["points"]) == 24
    pts = {p[0]: p[1] for p in series["allowed"]["points"]}
    assert pts[_hour_floor(now) - 2 * 3600] == 5
    assert {p[0]: p[1] for p in series["blocked"]["points"]}[_hour_floor(now) - 2 * 3600] == 2
    # Prometheus is never asked for verdict totals (B5: it misses edge decisions).
    assert not any(p.endswith("/query_range") for p in prom.paths())
    match = coll.pipelines[0][0]["$match"]
    assert "$gte" in match["timestamp"]
    assert match["tenant_id"] == "t-acme"


def test_traffic_30d_is_a_daily_database_rollup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm())
    coll = FakeColl([])
    monkeypatch.setattr(database_mod, "mongo_collection", coll)
    body = _client(_ident("auditor")).get("/api/dashboard/trends/traffic?range=30d").json()
    assert body["source"] == "database"
    assert body["bucket_seconds"] == 86400
    assert len(body["series"][0]["points"]) == 30
    assert '"unit": "day"' in str(coll.pipelines[0]).replace("'", '"')


def test_traffic_90d_refused_beyond_activity_retention(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm())
    monkeypatch.setattr(database_mod, "mongo_collection", FakeColl([]))
    r = _client(_ident("auditor")).get("/api/dashboard/trends/traffic?range=90d")
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert detail["code"] == "range_unavailable"
    assert detail["reason"] == "database_retention"
    assert detail["kept"] == "30d"


def test_blocks_by_reason_groups_stored_decided_by(monkeypatch: pytest.MonkeyPatch) -> None:
    """R23: blocks per hour by ``decided_by`` from activity rows; rows without it are not guessed."""
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm())
    now = time.time()
    h1 = datetime.fromtimestamp(_hour_floor(now) - 3600, tz=timezone.utc)
    coll = FakeColl(
        [
            {"_id": {"t": h1, "k": "block_list"}, "count": 3},
            {"_id": {"t": h1, "k": "ai"}, "count": 1},
            {"_id": {"t": h1, "k": None}, "count": 4},
        ]
    )
    monkeypatch.setattr(database_mod, "mongo_collection", coll)
    body = _client(_ident("auditor")).get("/api/dashboard/trends/blocks_by_reason?range=24h").json()
    assert body["source"] == "database"
    series = {s["id"]: {p[0]: p[1] for p in s["points"]} for s in body["series"]}
    assert series["block_list"][_hour_floor(now) - 3600] == 3
    assert series["ai"][_hour_floor(now) - 3600] == 1
    assert series["not_recorded"][_hour_floor(now) - 3600] == 4
    match = coll.pipelines[0][0]["$match"]
    assert match["verdict"] == {"$regex": "^block"}


def test_ai_outcomes_come_from_rows_decided_by_ai(monkeypatch: pytest.MonkeyPatch) -> None:
    """R24: Blocked by AI / Warned come from rows the AI decided (database), not from a mixed counter."""
    monkeypatch.setattr(classifier_mod, "http_client", FakeProm())
    coll = FakeColl([])
    monkeypatch.setattr(database_mod, "mongo_collection", coll)
    body = _client(_ident("auditor")).get("/api/dashboard/trends/ai_outcomes?range=24h").json()
    assert body["source"] == "database"
    assert {s["id"] for s in body["series"]} == {"blocked_by_ai", "warned_by_ai"}
    assert coll.pipelines[0][0]["$match"]["decided_by"] == "ai"


def test_ai_checked_uses_the_named_server_side_query(monkeypatch: pytest.MonkeyPatch) -> None:
    end = _hour_floor(time.time())
    values = [[end - 3600 * i, "4"] for i in (0, 1, 3)]  # hour end-2h missing → gap
    prom = FakeProm(matrix={'swg_classify_path_total{path="ml_path"}': values})
    monkeypatch.setattr(classifier_mod, "http_client", prom)
    r = _client(_ident("auditor")).get(
        "/api/dashboard/trends/ai_checked?range=24h&query=up&expr=up&promql=up"
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "prometheus"
    qr = [p for u, p in prom.calls if u.endswith("/api/v1/query_range")]
    assert len(qr) == 1
    assert 'swg_classify_path_total{path="ml_path"}' in qr[0]["query"]
    assert qr[0]["query"] != "up"
    assert int(float(qr[0]["step"])) == 3600
    pts = body["series"][0]["points"]
    assert len(pts) == 24
    by_t = {p[0]: p[1] for p in pts}
    # A point at evaluation time T is the count for the bucket that starts at T - step.
    assert by_t[end - 3600] == 4
    assert by_t[end - 3 * 3600] is None
    assert body["gaps"], "a missing hour must be a gap, never a zero"


def test_ai_time_nan_is_a_gap_and_30d_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    end = _hour_floor(time.time())
    prom = FakeProm(
        runtime_retention="7d",
        matrix={"swg_request_duration_seconds_bucket": [[end, "NaN"], [end - 3600, "0.25"]]},
    )
    monkeypatch.setattr(classifier_mod, "http_client", prom)
    c = _client(_ident("auditor"))
    body = c.get("/api/dashboard/trends/ai_time?range=24h").json()
    assert body["source"] == "prometheus"
    assert body["unit"] == "seconds"
    assert {s["id"] for s in body["series"]} == {"p50", "p95"}
    for s in body["series"]:
        by_t = {p[0]: p[1] for p in s["points"]}
        assert by_t[end - 3600] is None  # NaN is not a number to draw
        assert by_t[end - 7200] == 0.25
        for v in by_t.values():
            assert v is None or not math.isnan(v)
    r = c.get("/api/dashboard/trends/ai_time?range=30d")
    assert r.status_code == 422
    assert r.json()["detail"]["reason"] == "prometheus_retention"
    assert r.json()["detail"]["kept"] == "7d"


def test_prometheus_down_chart_is_unavailable_not_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", None)
    r = _client(_ident("auditor")).get("/api/dashboard/trends/ai_checked?range=1h")
    assert r.status_code == 200
    body = r.json()
    assert body["available"] is False
    assert body["reason"] == "prometheus_unreachable"
    assert body["series"] == []


def test_main_app_registers_the_new_routes() -> None:
    from sidecar.app import main as app_main

    paths = set()
    for route in app_main.app.routes:
        p = getattr(route, "path", None)
        if p:
            paths.add(p)
        if hasattr(route, "effective_route_contexts"):
            for ctx in route.effective_route_contexts():
                paths.add(ctx.path)
    for p in (
        "/api/dashboard/trends/meta",
        "/api/dashboard/trends/{chart}",
        "/api/dashboard/top-subjects",
        "/api/dashboard/subjects/{code}/reveal",
    ):
        assert p in paths, p
