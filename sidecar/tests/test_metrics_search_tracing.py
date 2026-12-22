"""metrics_api, search_api, tracing — direct async calls with mocked I/O."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi import HTTPException

from sidecar.app import classifier as classifier_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod
from sidecar.app import search_api as search_mod
from sidecar.app import tracing as tracing_mod
from sidecar.app.auth import Identity
from bson import ObjectId


def _auditor() -> Identity:
    return Identity(tenant_id="t-acme", user_id="alice", claims={}, roles=["auditor"])


def _super() -> Identity:
    return Identity(tenant_id="global", user_id="root", claims={}, roles=["superadmin"])


def test_principal_tenant_and_mongo_filter() -> None:
    """Verify principal tenant and mongo filter."""
    assert metrics_mod._principal_tenant(_auditor()) == "t-acme"
    assert metrics_mod._mongo_tenant_filter(_super(), all_tenants=True) == {}
    assert metrics_mod._mongo_tenant_filter(_super()) == {"tenant_id": "global"}
    assert metrics_mod._mongo_tenant_filter(_auditor()) == {"tenant_id": "t-acme"}


def test_destination_host_from_url() -> None:
    """Verify destination host from url."""
    assert metrics_mod._destination_host_from_url("https://Example.com:8443/path") == "example.com:8443"
    assert metrics_mod._destination_host_from_url("https://cdn.test/x") == "cdn.test"
    assert metrics_mod._destination_host_from_url("") == ""


def test_traffic_verdict_filter() -> None:
    """Verify traffic verdict filter."""
    assert metrics_mod._traffic_verdict_filter(None) is None
    assert metrics_mod._traffic_verdict_filter("  all  ") is None
    assert metrics_mod._traffic_verdict_filter("allow") == {"verdict": "allow"}
    assert metrics_mod._traffic_verdict_filter("BLOCK") == {"verdict": {"$regex": "^block"}}
    assert metrics_mod._traffic_verdict_filter("rbi") == {"verdict": "rbi"}
    with pytest.raises(HTTPException):
        metrics_mod._traffic_verdict_filter("bad*verdict")


def test_traffic_search_filter() -> None:
    """Verify traffic search filter."""
    assert metrics_mod._traffic_search_filter(None) is None
    assert metrics_mod._traffic_search_filter("   ") is None
    sf = metrics_mod._traffic_search_filter("Bob")
    assert isinstance(sf, dict)
    ors = sf.get("$or") or []
    assert len(ors) == 8
    assert ors[0]["user_id"]["$options"] == "i"
    fields = {next(iter(item)) for item in ors}
    assert fields == {
        "user_id",
        "client_ip",
        "source_hostname",
        "os_user",
        "device_id",
        "url",
        "reason",
        "decided_by",
    }
    with pytest.raises(HTTPException):
        metrics_mod._traffic_search_filter("x" * 129)


@pytest.mark.asyncio
async def test_count_active_threat_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify count active threat urls."""
    r = MagicMock()
    r.scard = AsyncMock(return_value=2)
    r.smembers = AsyncMock(return_value={"h1", "h2"})
    pipe = MagicMock()
    pipe.exists = MagicMock(return_value=pipe)
    pipe.execute = AsyncMock(return_value=[1, 0])
    r.pipeline = MagicMock(return_value=pipe)
    monkeypatch.setattr(database_mod, "redis_client", r)
    n = await metrics_mod._count_active_threat_urls("global")
    assert n == 1


@pytest.mark.asyncio
async def test_count_active_threat_urls_large_index_uses_fast_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Large threat indexes must not fan out unbounded EXISTS checks."""
    r = MagicMock()
    r.scard = AsyncMock(return_value=9000)
    monkeypatch.setattr(database_mod, "redis_client", r)
    n = await metrics_mod._count_active_threat_urls("global")
    assert n == 9000
    r.smembers.assert_not_called()


@pytest.mark.asyncio
async def test_count_active_threat_urls_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify count active threat urls error."""
    r = MagicMock()
    from redis.exceptions import RedisError

    r.scard = AsyncMock(side_effect=RedisError("x"))
    monkeypatch.setattr(database_mod, "redis_client", r)
    # Redis error → "blind" sentinel, never a reassuring 0 threats.
    assert await metrics_mod._count_active_threat_urls("global") == metrics_mod._REDIS_THREAT_COUNT_BLIND


@pytest.mark.asyncio
async def test_http_get_ok_and_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify http get ok and fail."""
    class Resp:
        status_code = 200

    client = MagicMock()
    client.get = AsyncMock(return_value=Resp())
    ok, msg = await metrics_mod._http_get(client, "http://x")
    assert ok and msg == "ok"

    client.get = AsyncMock(side_effect=httpx.ConnectError("boom", request=httpx.Request("GET", "http://y")))
    ok2, msg2 = await metrics_mod._http_get(client, "http://y")
    assert ok2 is False


@pytest.mark.asyncio
async def test_milvus_healthy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify milvus healthy."""
    # W6F: health reads the live handle in classifier_ml (the facade's copy is import-time None).
    from sidecar.app import classifier_ml

    monkeypatch.setattr(classifier_ml, "milvus_collection", None)
    monkeypatch.setattr(metrics_mod.config, "LAZY_MILVUS_INIT", False)  # lazy init reports "deferred", not down
    ok, msg = await metrics_mod._milvus_healthy()
    assert ok is False

    coll = MagicMock()
    coll.num_entities = 3
    monkeypatch.setattr(classifier_ml, "milvus_collection", coll)
    ok2, msg2 = await metrics_mod._milvus_healthy()
    assert ok2 and msg2 == "ok"

    class BadColl:
        @property
        def num_entities(self) -> int:
            raise RuntimeError("mv")

    monkeypatch.setattr(classifier_ml, "milvus_collection", BadColl())
    ok3, _ = await metrics_mod._milvus_healthy()
    assert ok3 is False


@pytest.mark.asyncio
async def test_dashboard_traffic_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard traffic requests."""
    from datetime import datetime, timezone

    oid = ObjectId()
    sample = {
        "_id": oid,
        "timestamp": datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        "user_id": "bob",
        "client_ip": "10.0.0.1",
        "url": "https://evil.example/phish",
        "verdict": "block",
        "final_score": 0.91,
        "ja3_hash": "abc",
    }

    class IterCursor:
        def __init__(self, docs: list) -> None:
            self._docs = docs
            self._i = 0

        def sort(self, *_a, **_k):
            return self

        def limit(self, *_a, **_k):
            return self

        def __aiter__(self):
            self._i = 0
            return self

        async def __anext__(self):
            if self._i >= len(self._docs):
                raise StopAsyncIteration
            d = self._docs[self._i]
            self._i += 1
            return d

    mc = MagicMock()
    mc.find = MagicMock(return_value=IterCursor([sample]))
    monkeypatch.setattr(database_mod, "mongo_collection", mc)

    out = await metrics_mod.dashboard_traffic_requests(
        hours=24,
        limit=50,
        verdict="block",
        channel=None,
        search="10.0",
        after_id=None,
        exclude_noise=False,
        all_tenants=False,
        principal=_auditor(),
    )
    assert len(out["items"]) == 1
    assert out["items"][0]["destination"] == "evil.example"
    assert out["items"][0]["action"] == "block"
    assert out["items"][0]["verdict"] == "block"
    assert out["items"][0]["score"] == 0.91
    assert out["items"][0]["user_id"] == "bob"
    assert out["items"][0]["client_ip"] == "10.0.0.1"
    assert out["items"][0]["source_label"] == "10.0.0.1 · bob"
    assert out["items"][0]["source_hostname"] is None
    assert out["has_more"] is False
    q = mc.find.call_args.args[0]
    # W2-PF10: each filter is one clause of $and (a top-level $or was overwritten by the next filter's $or).
    search = [c for c in q["$and"] if "$or" in c and any("user_id" in x for x in c["$or"])]
    assert len(search) == 1
    assert search[0]["$or"][0]["user_id"]["$options"] == "i"


def test_traffic_item_hides_service_sub_and_formats_source() -> None:
    from sidecar.app.metrics_api import _traffic_item_source

    hidden = _traffic_item_source({"user_id": "envoy-wasm", "client_ip": "192.168.122.21"})
    assert hidden["user_id"] == "unattributed"
    assert "envoy-wasm" not in (hidden["source_label"] or "")
    assert hidden["source_label"] == "192.168.122.21 · (no user)"

    probe = _traffic_item_source({"user_id": "google-dz-cls", "client_ip": "172.18.0.1"})
    assert probe["user_id"] == "unattributed"
    assert "google-dz-cls" not in (probe["source_label"] or "")

    win = _traffic_item_source(
        {
            "user_id": r"WIN11-01\Administrateur",
            "client_ip": "192.168.122.21",
            "source_hostname": "WIN11-01",
            "os_user": "Administrateur",
            "device_id": "dev-1",
        }
    )
    assert win["user_id"] == r"WIN11-01\Administrateur"
    assert win["source_label"] == r"WIN11-01 · 192.168.122.21 · WIN11-01\Administrateur"


@pytest.mark.asyncio
async def test_dashboard_traffic_requests_mongo_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard traffic requests mongo none."""
    monkeypatch.setattr(database_mod, "mongo_collection", None)

    with pytest.raises(HTTPException) as ei:
        await metrics_mod.dashboard_traffic_requests(
            hours=24, limit=10, verdict=None, search=None, after_id=None, principal=_auditor()
        )
    assert ei.value.status_code == 503


@pytest.mark.asyncio
async def test_dashboard_verdict_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard verdict counts."""
    mc = MagicMock()
    mc.count_documents = AsyncMock(side_effect=[100, 12, 5])
    monkeypatch.setattr(database_mod, "mongo_collection", mc)

    out = await metrics_mod.dashboard_verdict_counts(hours=48, principal=_auditor())
    # The response also carries on-demand RBI counters now; check the verdict fields.
    assert {k: out[k] for k in ("allow", "block", "rbi", "window_hours")} == {"allow": 100, "block": 12, "rbi": 5, "window_hours": 48}
    assert len(mc.count_documents.await_args_list) == 3
    first = mc.count_documents.await_args_list[0].args[0]
    assert first["tenant_id"] == "t-acme"
    assert first["verdict"] == "allow"


@pytest.mark.asyncio
async def test_dashboard_verdict_counts_superadmin_no_tenant_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard verdict counts superadmin no tenant filter."""
    mc = MagicMock()
    mc.count_documents = AsyncMock(side_effect=[1, 2, 3])
    monkeypatch.setattr(database_mod, "mongo_collection", mc)

    await metrics_mod.dashboard_verdict_counts(hours=24, principal=_super())
    first = mc.count_documents.await_args_list[0].args[0]
    assert "tenant_id" not in first


@pytest.mark.asyncio
async def test_dashboard_verdict_counts_mongo_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard verdict counts mongo none."""
    monkeypatch.setattr(database_mod, "mongo_collection", None)

    with pytest.raises(HTTPException) as ei:
        await metrics_mod.dashboard_verdict_counts(hours=24, principal=_auditor())
    assert ei.value.status_code == 503


@pytest.mark.asyncio
async def test_dashboard_metrics(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard metrics including on-demand RBI session counters."""
    mc = MagicMock()
    mc.count_documents = AsyncMock(side_effect=[100, 12, 5])
    monkeypatch.setattr(database_mod, "mongo_collection", mc)
    monkeypatch.setattr(database_mod, "rbi_sessions_collection", None)
    monkeypatch.setattr(metrics_mod, "_count_active_threat_urls", AsyncMock(return_value=7))
    out = await metrics_mod._compute_dashboard_metrics(_auditor())
    assert out["total_requests_24h"] == 100
    assert out["block_rate_percent"] == 12.0
    assert out["active_threats"] == 7
    assert out["rbi_sessions_today"] == 5
    assert out["rbi_ondemand_active"] == 0
    assert out["rbi_ondemand_today"] == 0
    assert out["rbi_ondemand_total"] == 0


@pytest.mark.asyncio
async def test_ondemand_rbi_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """On-demand RBI counts come from rbi_sessions, not classify verdicts."""

    class _Cur:
        def __init__(self, rows):
            self.rows = rows

        async def to_list(self, length=None):
            return self.rows[: (length or 20)]

    class _Rbi:
        async def count_documents(self, filt):
            if filt.get("status") == "active":
                return 2
            if "created_at" in filt:
                return 3
            return 12

        def aggregate(self, *_a, **_k):
            return _Cur([{"_id": "admin", "n": 2}, {"_id": "appeal_inspect", "n": 1}])

    monkeypatch.setattr(database_mod, "rbi_sessions_collection", _Rbi())
    out = await metrics_mod._ondemand_rbi_counts({})
    assert out["rbi_ondemand_active"] == 2
    assert out["rbi_ondemand_today"] == 3
    assert out["rbi_ondemand_total"] == 12
    assert out["rbi_ondemand_by_purpose"]["admin"] == 2
    assert out["rbi_ondemand_by_purpose"]["appeal_inspect"] == 1


@pytest.mark.asyncio
async def test_dashboard_health_details(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard health details."""
    class Resp:
        status_code = 200

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, *_a, **_k):
            return Resp()

    monkeypatch.setattr(config_mod, "DEV_MODE", False)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8000")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    r = MagicMock()
    r.ping = AsyncMock()
    monkeypatch.setattr(database_mod, "redis_client", r)
    mongo_client = MagicMock()
    mongo_client.admin = MagicMock(command=AsyncMock())
    monkeypatch.setattr(database_mod, "mongo_client", mongo_client)
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(True, "ok")))
    body = await metrics_mod.dashboard_health_details(_auditor())
    assert body["redis"]["healthy"] is True
    assert body["mongodb"]["healthy"] is True
    assert body["milvus"]["healthy"] is True


@pytest.mark.asyncio
async def test_dashboard_health_details_dev_mode_triton_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard health details dev mode triton skip."""
    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, url, *_a, **_k):
            class Resp:
                pass

            r = Resp()
            if "v2/health/ready" in str(url):
                r.status_code = 503
            else:
                r.status_code = 200
            return r

    monkeypatch.setattr(config_mod, "DEV_MODE", True)
    monkeypatch.setattr(config_mod, "TRITON_URL", "http://triton:8000")
    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: FakeClient())
    monkeypatch.setattr(database_mod, "redis_client", MagicMock(ping=AsyncMock()))
    monkeypatch.setattr(database_mod, "mongo_client", MagicMock(admin=MagicMock(command=AsyncMock())))
    monkeypatch.setattr(metrics_mod, "_milvus_healthy", AsyncMock(return_value=(False, "down")))
    body = await metrics_mod.dashboard_health_details(_auditor())
    # W2-J: DEV_MODE must not rewrite Triton healthy without probing.
    assert body["triton"]["healthy"] is False
    assert "skipped_dev_mode" not in body["triton"].get("message", "")


@pytest.mark.asyncio
async def test_dashboard_runtime_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard runtime errors."""
    out = await metrics_mod.dashboard_runtime_errors(_auditor())
    assert "swg_redis_errors_total" in out


def test_counter_and_histogram_helpers() -> None:
    """Verify counter and histogram helpers."""
    from prometheus_client import CollectorRegistry, Counter

    reg = CollectorRegistry()
    labelled = Counter("t_labelled_total", "t", ["k"], registry=reg)
    labelled.labels("a").inc(2)
    labelled.labels("b").inc(1)
    plain = Counter("t_plain_total", "t", registry=reg)  # unlabelled: no ``_metrics`` dict
    plain.inc(4)
    assert metrics_mod._counter_total(labelled) == 3.0
    assert metrics_mod._counter_total(plain) == 4.0
    assert metrics_mod._counter_total(object()) == 0.0

    h = MagicMock()
    h._count.get = MagicMock(return_value=5.0)
    assert metrics_mod._histogram_count(h) == 5.0


class _OpsRedis:
    """Minimal async Redis for dashboard_operations."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}

    async def xlen(self, _name: str) -> int:
        return 0

    async def xpending(self, *_a, **_k):
        return {"pending": 0}

    async def get(self, key: str):
        return self.kv.get(key)

    async def ttl(self, _key: str) -> int:
        return -1

    async def scard(self, _key: str) -> int:
        return 0

    async def exists(self, _key: str) -> int:
        return 0

    async def info(self, *_a, **_k):
        return {"used_memory_human": "1M", "used_memory": 100}

    async def dbsize(self) -> int:
        return 3


@pytest.mark.asyncio
async def test_dashboard_operations(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify dashboard operations."""
    from datetime import UTC, datetime

    r = _OpsRedis()
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(database_mod, "background_leader", False)
    monkeypatch.setattr(database_mod, "background_leader_value", "tok")

    tf_coll = MagicMock()
    tf_coll.find_one = AsyncMock(return_value={"timestamp": datetime.now(UTC), "source": "s"})
    learner_coll = MagicMock()
    learner_coll.find_one = AsyncMock(return_value=None)
    mongo_coll = MagicMock()
    mongo_coll.database = {"threat_feed_ingestion": tf_coll, "learner_actions": learner_coll}
    monkeypatch.setattr(database_mod, "mongo_collection", mongo_coll)

    mongo_client = MagicMock()
    swg_db = MagicMock()
    swg_db.command = AsyncMock(
        return_value={"dataSize": 1, "storageSize": 2, "collections": 3, "objects": 4}
    )
    mongo_client.__getitem__ = MagicMock(return_value=swg_db)
    monkeypatch.setattr(database_mod, "mongo_client", mongo_client)

    class RepoResp:
        status_code = 200

        def json(self):
            return [{"name": "m1"}]

    class InfClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def get(self, *_a, **_k):
            return RepoResp()

    monkeypatch.setattr(metrics_mod.httpx, "AsyncClient", lambda *a, **k: InfClient())
    monkeypatch.setattr(config_mod, "SIEM_WEBHOOK_URL", "")
    monkeypatch.setattr(config_mod, "GPU_MAX_CONCURRENT_HEAVY", 1)

    out = await metrics_mod.dashboard_operations(_auditor())
    assert "threat_feed" in out and "offline_heavy" in out
    assert out["learner"]["dry_run"] == config_mod.LEARNER_DRY_RUN
    assert out["inference"].get("triton_models") == ["m1"]


@pytest.mark.asyncio
async def test_global_search(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify global search."""
    r = MagicMock()
    # Search streams set members with SSCAN now (large lists).
    _members = {"swg:whitelist": ["youtube.com"], "swg:blocklist": ["bad.evil"]}

    async def _sscan(key, cursor=0, count=None):
        return 0, next((v for k, v in _members.items() if key.endswith(k)), [])

    r.sscan = AsyncMock(side_effect=_sscan)
    r.hgetall = AsyncMock(return_value={"x.com": "allow"})

    class _Cur:
        def __aiter__(self):
            async def _g():
                yield {"seq": 1, "action": "login", "user_id": "u", "details": {"domain": "x"}}

            return _g()

        def sort(self, *_a, **_k):
            return self

        def limit(self, _n):
            return self

    ac = MagicMock()
    ac.find = MagicMock(return_value=_Cur())
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(database_mod, "admin_audit_collection", ac)
    body = await search_mod.global_search(q="you", principal=_auditor())
    # W4-H puts People / PCs / Activity groups first; select the policy group by id, not position.
    policies = next(g for g in body["groups"] if g["id"] == "policies")
    kinds = {i["kind"] for i in policies["items"]}
    assert "whitelist" in kinds
    assert any(g["id"] == "audit" for g in body["groups"])


@pytest.mark.asyncio
async def test_global_search_superadmin_no_tenant_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify global search superadmin no tenant filter."""
    r = MagicMock()
    r.smembers = AsyncMock(return_value=set())
    r.sscan = AsyncMock(return_value=(0, []))
    r.hgetall = AsyncMock(return_value={})

    class _Cur:
        def __aiter__(self):
            async def _g():
                if False:
                    yield {}

            return _g()

        def sort(self, *_a, **_k):
            return self

        def limit(self, _n):
            return self

    ac = MagicMock()
    ac.find = MagicMock(return_value=_Cur())
    monkeypatch.setattr(database_mod, "redis_client", r)
    monkeypatch.setattr(database_mod, "admin_audit_collection", ac)
    await search_mod.global_search(q="z", principal=_super())


def test_safe_regex_fragment() -> None:
    """Verify safe regex fragment."""
    assert "evil" in search_mod._safe_regex_fragment("evil")


def test_init_tracing_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify init tracing disabled."""
    monkeypatch.setattr(config_mod, "TRACING_ENABLED", False)
    app = MagicMock()
    tracing_mod.init_tracing(app)
    assert tracing_mod.get_tracer() is None


def test_init_tracing_failure_opens(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify init tracing failure opens."""
    monkeypatch.setattr(config_mod, "TRACING_ENABLED", True)
    with patch.object(tracing_mod, "TracerProvider", side_effect=RuntimeError("no otel")):
        app = MagicMock()
        tracing_mod.init_tracing(app)
    assert tracing_mod.get_tracer() is None
