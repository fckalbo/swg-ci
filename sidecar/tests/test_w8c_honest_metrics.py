"""W8C-3: honest numbers behind the console widgets.

- B14 / R7 / R13: ``top-blocked-domains`` aggregates the window newest first (no unsorted
  ``find().limit(5000)``) and splits each domain by the stored ``decided_by`` only.
- R6: ``verdict-counts?compare=yesterday`` runs a real offset-window query, or says why it cannot.
- R5: ``system-health`` carries ``upstream``: "not_set_up" unless the synthetic probe reports.
- ``top-subjects``: pseudonym codes (HMAC per day with an appliance secret), ``soc_reader``; reveal is
  ``admin_or_soc`` and audited ``subject.revealed`` (fails closed when the trail cannot be written).
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from sidecar.app import classifier as classifier_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app.admin_identity import get_admin_identity
from sidecar.app.auth import Identity


def _trends():
    from sidecar.app import dashboard_trends

    return dashboard_trends


def _ident(*roles: str) -> Identity:
    return Identity(tenant_id="t-acme", user_id="u1", claims={}, roles=list(roles))


class _AggCursor:
    def __init__(self, rows):
        self._rows = rows

    async def to_list(self, length=None):
        return list(self._rows)


class AggColl:
    def __init__(self, rows):
        self.rows = rows
        self.pipelines: list[list[dict[str, Any]]] = []

    def aggregate(self, pipeline, **_k):
        self.pipelines.append(pipeline)
        return _AggCursor(self.rows)

    def find(self, *_a, **_k):
        raise AssertionError("must aggregate over the window, not sample with find()")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(config_mod, "TRAFFIC_RETENTION_DAYS", 30)
    try:
        _trends()._reset_caches()
    except ImportError:
        pass
    yield


# ---------------------------------------------------------------- B14 top-blocked-domains


@pytest.mark.asyncio
async def test_top_blocked_domains_aggregates_newest_first(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = AggColl(
        [
            {
                "groups": [
                    {"_id": {"o": "https://a.example", "d": "block_list"}, "count": 3},
                    {"_id": {"o": "https://A.example:443", "d": "ai"}, "count": 1},
                    {"_id": {"o": "http://b.example:8080", "d": None}, "count": 2},
                ],
                "scanned": [{"n": 6}],
            }
        ]
    )
    monkeypatch.setattr(database_mod, "mongo_collection", coll)
    out = await metrics_mod.dashboard_top_blocked_domains(
        hours=24, limit=10, sample_limit=5000, all_tenants=False, principal=_ident("auditor")
    )
    pipe = coll.pipelines[0]
    stages = [next(iter(s)) for s in pipe]
    assert stages[0] == "$match"
    assert pipe[0]["$match"]["verdict"] == {"$regex": "^block"}
    assert "$sort" in stages and "$limit" in stages
    assert stages.index("$sort") < stages.index("$limit")
    assert pipe[stages.index("$sort")]["$sort"] == {"timestamp": -1}
    assert out["order"] == "newest_first"
    assert out["items"][0] == {"domain": "a.example", "count": 4, "by_decided_by": {"block_list": 3, "ai": 1}}
    assert out["items"][1] == {"domain": "b.example:8080", "count": 2, "by_decided_by": {"not_recorded": 2}}
    assert out["rows_scanned"] == 6
    assert out["window_complete"] is True
    # R7 / R13: no free-text "reason" claim: only what each row stores (decided_by).
    assert all("reason" not in item for item in out["items"])


@pytest.mark.asyncio
async def test_top_blocked_domains_says_when_the_window_is_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    coll = AggColl([{"groups": [{"_id": {"o": "https://a.example", "d": "ai"}, "count": 100}], "scanned": [{"n": 100}]}])
    monkeypatch.setattr(database_mod, "mongo_collection", coll)
    out = await metrics_mod.dashboard_top_blocked_domains(
        hours=24, limit=10, sample_limit=100, all_tenants=False, principal=_ident("auditor")
    )
    assert out["window_complete"] is False


# ---------------------------------------------------------------- R6 verdict-counts compare


@pytest.mark.asyncio
async def test_verdict_counts_compare_yesterday_is_a_real_offset_query(monkeypatch: pytest.MonkeyPatch) -> None:
    mc = MagicMock()
    mc.count_documents = AsyncMock(side_effect=[7, 1, 0, 3, 2, 1])
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    monkeypatch.setattr(metrics_mod, "_ondemand_rbi_counts", AsyncMock(return_value={}))
    out = await metrics_mod.dashboard_verdict_counts(
        hours=24, all_tenants=False, compare="yesterday", principal=_ident("auditor")
    )
    assert out["allow"] == 7
    prev = out["previous"]
    assert (prev["allow"], prev["block"], prev["rbi"]) == (3, 2, 1)
    q_now = mc.count_documents.await_args_list[0].args[0]
    q_prev = mc.count_documents.await_args_list[3].args[0]
    assert "$lt" in q_prev["timestamp"]
    shift = q_now["timestamp"]["$gte"] - q_prev["timestamp"]["$gte"]
    assert abs(shift - timedelta(hours=24)) < timedelta(seconds=5)
    assert prev["offset_hours"] == 24


@pytest.mark.asyncio
async def test_verdict_counts_without_compare_has_no_previous(monkeypatch: pytest.MonkeyPatch) -> None:
    mc = MagicMock()
    mc.count_documents = AsyncMock(side_effect=[7, 1, 0])
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    monkeypatch.setattr(metrics_mod, "_ondemand_rbi_counts", AsyncMock(return_value={}))
    out = await metrics_mod.dashboard_verdict_counts(hours=24, all_tenants=False, principal=_ident("auditor"))
    assert "previous" not in out
    assert mc.count_documents.await_count == 3


@pytest.mark.asyncio
async def test_verdict_counts_compare_refused_for_lifetime(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(database_mod, "mongo_collection", MagicMock())
    with pytest.raises(HTTPException) as exc:
        await metrics_mod.dashboard_verdict_counts(
            hours=0, all_tenants=False, compare="yesterday", principal=_ident("auditor")
        )
    assert exc.value.status_code == 422


@pytest.mark.asyncio
async def test_verdict_counts_compare_beyond_retention_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "TRAFFIC_RETENTION_DAYS", 7)
    mc = MagicMock()
    mc.count_documents = AsyncMock(side_effect=[7, 1, 0])
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    monkeypatch.setattr(metrics_mod, "_ondemand_rbi_counts", AsyncMock(return_value={}))
    out = await metrics_mod.dashboard_verdict_counts(
        hours=168, all_tenants=False, compare="yesterday", principal=_ident("auditor")
    )
    assert out["previous"] is None
    assert out["previous_unavailable"] == "older_than_retention"
    assert mc.count_documents.await_count == 3


# ---------------------------------------------------------------- R5 upstream probe


class _VecResp:
    def __init__(self, payload):
        self.status_code = 200
        self._payload = payload

    def json(self):
        return self._payload


class VecProm:
    def __init__(self, ts: float | None, up: float | None):
        self.ts = ts
        self.up = up
        self.queries: list[str] = []

    async def get(self, url, params=None, timeout=None):
        q = str((params or {}).get("query") or "")
        self.queries.append(q)
        val = self.ts if "probe_timestamp" in q else self.up
        result = [] if val is None else [{"metric": {}, "value": [time.time(), str(val)]}]
        return _VecResp({"status": "success", "data": {"resultType": "vector", "result": result}})


@pytest.mark.asyncio
async def test_upstream_not_measured_when_prometheus_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", None)
    out = await _trends().collect_upstream_status()
    assert out["status"] == "not_measured"
    assert out["checked_at"] is None


@pytest.mark.asyncio
async def test_upstream_not_set_up_without_probe_series(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier_mod, "http_client", VecProm(ts=None, up=None))
    out = await _trends().collect_upstream_status()
    assert out["status"] == "not_set_up"
    assert out["checked_at"] is None


@pytest.mark.asyncio
async def test_upstream_ok_down_and_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    now = time.time()
    monkeypatch.setattr(classifier_mod, "http_client", VecProm(ts=now - 30, up=1))
    ok = await _trends().collect_upstream_status()
    assert ok["status"] == "ok"
    assert ok["checked_at"]
    _trends()._reset_caches()
    monkeypatch.setattr(classifier_mod, "http_client", VecProm(ts=now - 30, up=0))
    assert (await _trends().collect_upstream_status())["status"] == "down"
    _trends()._reset_caches()
    monkeypatch.setattr(classifier_mod, "http_client", VecProm(ts=now - 900, up=1))
    stale = await _trends().collect_upstream_status()
    assert stale["status"] == "stale"


@pytest.mark.asyncio
async def test_system_health_carries_upstream(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.tests import test_system_health as tsh

    class Resp:
        status_code = 200
        text = "ready"

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, *_a, **_k):
            return Resp()

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    monkeypatch.setattr(classifier_mod, "http_client", None)
    tsh._patch_datastore(monkeypatch)
    tsh._patch_extras(monkeypatch, healthy=True)
    tsh._patch_optional_ffs_off(monkeypatch)
    body = await metrics_mod.dashboard_system_health(_ident("helpdesk"))
    assert body["upstream"]["status"] == "not_measured"
    assert "upstream" not in {c["id"] for c in body["components"]}


# ---------------------------------------------------------------- top-subjects + reveal

_USER_GROUPS = [
    {"_id": "CORP\\alice", "count": 5, "name": None},
    {"_id": "anonymous", "count": 4, "name": None},
    {"_id": "bob", "count": 2, "name": None},
    {"_id": "classify-probe", "count": 1, "name": None},
    {"_id": None, "count": 3, "name": None},
]


def _client(identity: Identity) -> TestClient:
    app = FastAPI()
    app.include_router(_trends().router)
    app.dependency_overrides[get_admin_identity] = lambda: identity
    return TestClient(app)


class _CountingRedis:
    """Redis double for the admin write limit: ``eval`` of the INCR+EXPIRE script counts per key."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}

    async def eval(self, _script, _numkeys, key, _ttl):
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]


@pytest.fixture
def subjects(monkeypatch: pytest.MonkeyPatch):
    coll = AggColl(_USER_GROUPS)
    monkeypatch.setattr(database_mod, "mongo_collection", coll)
    monkeypatch.setattr(database_mod, "redis_client", _CountingRedis())
    monkeypatch.setattr(config_mod, "JWT_SECRET_KEY", "unit-test-material-not-a-real-secret")
    return coll


def test_top_subjects_returns_codes_only(subjects) -> None:
    r = _client(_ident("soc_analyst")).get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "database"
    assert [i["count"] for i in body["items"]] == [5, 2]
    for item in body["items"]:
        assert set(item) == {"code", "count"}
        assert re.fullmatch(r"U-[A-Z2-7]{16,}", item["code"]), item["code"]
    assert body["unattributed_blocks"] == 8  # anonymous + probe + missing
    dumped = json.dumps(body)
    for raw in ("alice", "CORP", "bob", "probe", "anonymous"):
        assert raw not in dumped
    assert body["codes_valid_for"] == datetime.now(timezone.utc).strftime("%Y-%m-%d")
    pipe = subjects.pipelines[0]
    assert pipe[0]["$match"]["verdict"] == {"$regex": "^block"}
    assert pipe[0]["$match"]["tenant_id"] == "t-acme"


def test_top_subjects_codes_are_stable_per_day_only(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    c = _client(_ident("auditor"))
    a = c.get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h").json()["items"]
    b = c.get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h").json()["items"]
    assert a == b
    monkeypatch.setattr(_trends(), "_utc_day", lambda: "2001-01-01")
    other = c.get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h").json()["items"]
    assert [i["code"] for i in other] != [i["code"] for i in a]


def test_top_subjects_pc_groups_by_device(subjects) -> None:
    subjects.rows = [{"_id": "dev-123", "count": 3, "name": "PC-FIN-011"}, {"_id": None, "count": 1, "name": None}]
    body = _client(_ident("soc_analyst")).get("/api/dashboard/top-subjects?by=blocks&kind=pc&range=7d").json()
    assert re.fullmatch(r"P-[A-Z2-7]{16,}", body["items"][0]["code"])
    assert "PC-FIN" not in json.dumps(body) and "dev-123" not in json.dumps(body)
    assert "$device_id" in json.dumps(subjects.pipelines[0], default=str)


def test_top_subjects_gate_and_params(subjects) -> None:
    assert _client(_ident("helpdesk")).get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h").status_code == 403
    assert _client(_ident()).get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h").status_code == 403
    c = _client(_ident("soc_analyst"))
    assert c.get("/api/dashboard/top-subjects?by=bytes&kind=user&range=24h").status_code == 422
    assert c.get("/api/dashboard/top-subjects?by=blocks&kind=department&range=24h").status_code == 422
    r = c.get("/api/dashboard/top-subjects?by=blocks&kind=user&range=90d")
    assert r.status_code == 422


def test_top_subjects_refuses_without_appliance_secret(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "JWT_SECRET_KEY", "")
    monkeypatch.setattr("sidecar.app.jwt_tokens._load_jwt_private_key", lambda: "")
    r = _client(_ident("soc_analyst")).get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h")
    assert r.status_code == 503


def _first_code(c: TestClient) -> str:
    return c.get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h").json()["items"][0]["code"]


def test_reveal_is_admin_or_soc_and_audited(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    audit = AsyncMock(return_value={"seq": 1})
    monkeypatch.setattr(_trends(), "record_admin_change", audit)
    code = _first_code(_client(_ident("soc_analyst")))
    for role in ("auditor", "helpdesk", "policy_editor"):
        r = _client(_ident(role)).post(f"/api/dashboard/subjects/{code}/reveal?kind=user&range=24h")
        assert r.status_code == 403, role
    assert audit.await_count == 0
    r = _client(_ident("soc_analyst")).post(f"/api/dashboard/subjects/{code}/reveal?kind=user&range=24h")
    assert r.status_code == 200, r.text
    assert r.json()["subject"] == "CORP\\alice"
    assert audit.await_count == 1
    kwargs = audit.await_args.kwargs
    assert kwargs["action"] == "subject.revealed"
    assert kwargs["details"]["code"] == code
    assert kwargs["details"]["subject"] == "CORP\\alice"
    assert kwargs["user_id"] == "u1"


def test_reveal_unknown_code_is_404(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    audit = AsyncMock(return_value={"seq": 1})
    monkeypatch.setattr(_trends(), "record_admin_change", audit)
    r = _client(_ident("admin")).post("/api/dashboard/subjects/U-AAAAAA/reveal?kind=user&range=24h")
    assert r.status_code == 404
    assert audit.await_count == 0


def test_reveal_fails_closed_when_trail_write_fails(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_trends(), "record_admin_change", AsyncMock(side_effect=RuntimeError("trail down")))
    code = _first_code(_client(_ident("admin")))
    r = _client(_ident("admin")).post(f"/api/dashboard/subjects/{code}/reveal?kind=user&range=24h")
    assert r.status_code == 503
    assert "alice" not in r.text


# ---------------------------------------------------------------- review w8c-metrics: P2 / P3


def test_reveal_is_rate_limited_and_probes_count(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    """P2: reveal discloses identity; it goes through the admin write limit like other admin writes."""
    from sidecar.app import admin_rate_limit

    monkeypatch.setattr(admin_rate_limit, "ADMIN_WRITE_LIMIT_PER_MIN", 2)
    audit = AsyncMock(return_value={"seq": 1})
    monkeypatch.setattr(_trends(), "record_admin_change", audit)
    c = _client(_ident("soc_analyst"))
    code = _first_code(c)
    # An unknown-code probe is a request too: it uses up the budget.
    assert c.post("/api/dashboard/subjects/U-AAAAAAAAAAAAAAAA/reveal?kind=user&range=24h").status_code == 404
    assert c.post(f"/api/dashboard/subjects/{code}/reveal?kind=user&range=24h").status_code == 200
    r = c.post(f"/api/dashboard/subjects/{code}/reveal?kind=user&range=24h")
    assert r.status_code == 429
    assert "alice" not in r.text
    assert audit.await_count == 1


def test_reveal_fails_closed_without_rate_limit_store(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    audit = AsyncMock(return_value={"seq": 1})
    monkeypatch.setattr(_trends(), "record_admin_change", audit)
    code = _first_code(_client(_ident("admin")))
    monkeypatch.setattr(database_mod, "redis_client", None)
    r = _client(_ident("admin")).post(f"/api/dashboard/subjects/{code}/reveal?kind=user&range=24h")
    assert r.status_code == 503
    assert "alice" not in r.text
    assert audit.await_count == 0


def test_subject_codes_are_long_enough_not_to_collide() -> None:
    """P2: ~30-bit codes collide by the birthday bound; >= 80 bits keeps it negligible."""
    t = _trends()
    key = b"k" * 32
    codes = {t.subject_code(key, day="2026-12-21", tenant="t-acme", kind="user", subject=f"user{i}") for i in range(20000)}
    assert len(codes) == 20000
    for code in list(codes)[:50]:
        assert re.fullmatch(r"U-[A-Z2-7]{16,}", code), code
    # Still day-scoped and keyed.
    a = t.subject_code(key, day="2026-12-21", tenant="t-acme", kind="user", subject="bob")
    assert a != t.subject_code(key, day="2026-12-22", tenant="t-acme", kind="user", subject="bob")
    assert a != t.subject_code(b"j" * 32, day="2026-12-21", tenant="t-acme", kind="user", subject="bob")


def test_reveal_refuses_a_code_that_matches_two_subjects(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    """P2: on a collision reveal must refuse, never pick one of the two people."""
    audit = AsyncMock(return_value={"seq": 1})
    monkeypatch.setattr(_trends(), "record_admin_change", audit)
    monkeypatch.setattr(_trends(), "subject_code", lambda *_a, **_k: "U-COLLIDINGCODE00")
    r = _client(_ident("admin")).post("/api/dashboard/subjects/U-COLLIDINGCODE00/reveal?kind=user&range=24h")
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["code"] == "ambiguous_code"
    for raw in ("alice", "bob"):
        assert raw not in r.text
    assert audit.await_count == 0


def test_reveal_same_subject_in_two_groups_is_not_ambiguous(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    subjects.rows = [{"_id": "bob", "count": 2, "name": None}, {"_id": " bob ", "count": 1, "name": None}]
    audit = AsyncMock(return_value={"seq": 1})
    monkeypatch.setattr(_trends(), "record_admin_change", audit)
    c = _client(_ident("admin"))
    code = _first_code(c)
    r = c.post(f"/api/dashboard/subjects/{code}/reveal?kind=user&range=24h")
    assert r.status_code == 200, r.text
    assert r.json()["subject"] == "bob"


def test_top_subjects_group_count_is_bounded(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    """P3: the aggregate caps the number of groups it returns and says when the window was cut."""
    monkeypatch.setattr(_trends(), "_SUBJECT_GROUP_CAP", 3)
    body = _client(_ident("soc_analyst")).get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h").json()
    pipe = subjects.pipelines[0]
    stages = [next(iter(st)) for st in pipe]
    assert stages[:2] == ["$match", "$group"]
    assert "$sort" in stages and "$limit" in stages
    limit = next(st["$limit"] for st in pipe if "$limit" in st)
    assert limit == 4  # cap + 1, so a cut window is detected
    assert body["window_complete"] is False
    assert len(body["items"]) <= 3


def test_top_subjects_window_complete_when_under_cap(subjects) -> None:
    body = _client(_ident("soc_analyst")).get("/api/dashboard/top-subjects?by=blocks&kind=user&range=24h").json()
    assert body["window_complete"] is True


def test_reveal_refuses_when_group_cap_cut_the_window(subjects, monkeypatch: pytest.MonkeyPatch) -> None:
    """A cut window cannot prove a code is unique: refuse rather than reveal."""
    audit = AsyncMock(return_value={"seq": 1})
    monkeypatch.setattr(_trends(), "record_admin_change", audit)
    code = _first_code(_client(_ident("admin")))
    monkeypatch.setattr(_trends(), "_SUBJECT_GROUP_CAP", 3)
    r = _client(_ident("admin")).post(f"/api/dashboard/subjects/{code}/reveal?kind=user&range=24h")
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["code"] == "too_many_subjects"
    assert "alice" not in r.text
    assert audit.await_count == 0
