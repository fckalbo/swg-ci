"""Source identity: hide classify JWT subs; heartbeat IP → enrolled PC."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from sidecar.app import database as database_mod
from sidecar.app.classifier_io import log_request
from sidecar.app.policy.source_identity import (
    SOURCE_BY_IP_TTL_SECONDS,
    UNATTRIBUTED,
    SourceBinding,
    attach_source_fields,
    bind_classify_source,
    display_user_id,
    format_source_label,
    is_service_classifier_sub,
    public_user_id,
    remember_source,
    resolve_source,
    source_by_ip_key,
)
from sidecar.tests.conftest import FakeRedis


def test_service_sub_hidden() -> None:
    assert is_service_classifier_sub("envoy-wasm") is True
    assert is_service_classifier_sub("google-dz-cls") is True
    assert is_service_classifier_sub("admin-gui-probe") is True
    assert is_service_classifier_sub("anonymous") is True
    assert is_service_classifier_sub("") is True
    assert is_service_classifier_sub(None) is True
    assert is_service_classifier_sub(r"WIN11-01\Administrateur") is False
    assert is_service_classifier_sub("Administrateur") is False
    assert public_user_id("envoy-wasm") == UNATTRIBUTED
    assert public_user_id("google-dz-cls") == UNATTRIBUTED


def test_display_user_id_host_user() -> None:
    bound = SourceBinding(hostname="WIN11-01", os_user="Administrateur")
    assert display_user_id(bound) == r"WIN11-01\Administrateur"
    already = SourceBinding(hostname="WIN11-01", os_user=r"WIN11-01\Administrateur")
    assert display_user_id(already) == r"WIN11-01\Administrateur"
    assert display_user_id(SourceBinding(hostname="WIN11-01")) == "WIN11-01"
    assert display_user_id(SourceBinding()) == UNATTRIBUTED


def test_format_source_label() -> None:
    bound = SourceBinding(
        hostname="WIN11-01",
        os_user="Administrateur",
        client_ip="192.168.122.21",
    )
    assert format_source_label(bound) == r"WIN11-01 · 192.168.122.21 · WIN11-01\Administrateur"
    miss = SourceBinding(client_ip="192.168.122.78")
    assert format_source_label(miss, user_id="envoy-wasm") == "192.168.122.78 · (no user)"


@pytest.mark.asyncio
async def test_ip_map_hit_miss(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRedis()
    monkeypatch.setattr(database_mod, "redis_client", fake)

    async def _pass(fn, *args, **kwargs):
        return await fn(*args, **kwargs)

    monkeypatch.setattr("sidecar.app.redis_call.redis_call_or_none", _pass)

    miss = await resolve_source("global", "192.168.122.21")
    assert miss.hostname == ""
    assert miss.client_ip == "192.168.122.21"
    assert display_user_id(miss) == UNATTRIBUTED

    captured_ex: dict[str, int | None] = {}
    orig_set = fake.set

    async def _set(key: str, value: str, ex=None, nx=False):
        captured_ex["ex"] = ex
        return await orig_set(key, value, ex=ex, nx=nx)

    fake.set = _set  # type: ignore[method-assign]
    await remember_source(
        "global",
        "192.168.122.21",
        SourceBinding(device_id="dev-1", hostname="WIN11-01", os_user="Administrateur"),
    )
    key = source_by_ip_key("global", "192.168.122.21")
    assert key in fake.kv
    assert captured_ex.get("ex") == SOURCE_BY_IP_TTL_SECONDS
    hit = await resolve_source("global", "192.168.122.21")
    assert hit.device_id == "dev-1"
    assert hit.hostname == "WIN11-01"
    assert hit.os_user == "Administrateur"
    assert SOURCE_BY_IP_TTL_SECONDS == 900

    stale = await resolve_source("global", "192.168.122.99")
    assert stale.hostname == ""
    assert display_user_id(stale) == UNATTRIBUTED


@pytest.mark.asyncio
async def test_bind_classify_source_hides_jwt_sub(monkeypatch: pytest.MonkeyPatch) -> None:
    bound = SourceBinding(
        device_id="dev-1",
        hostname="WIN11-01",
        os_user="Administrateur",
        client_ip="192.168.122.21",
    )
    monkeypatch.setattr(
        "sidecar.app.policy.source_identity.resolve_source",
        AsyncMock(return_value=bound),
    )
    user, got = await bind_classify_source(
        tenant_id="global", jwt_sub="envoy-wasm", client_ip="192.168.122.21"
    )
    assert user == r"WIN11-01\Administrateur"
    assert got.hostname == "WIN11-01"
    user2, _ = await bind_classify_source(
        tenant_id="global", jwt_sub="google-dz-cls", client_ip="10.0.0.1"
    )
    assert user2 == r"WIN11-01\Administrateur"


@pytest.mark.asyncio
async def test_bind_unattributed_when_map_miss(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sidecar.app.policy.source_identity.resolve_source",
        AsyncMock(return_value=SourceBinding(client_ip="192.168.122.78")),
    )
    user, _ = await bind_classify_source(
        tenant_id="global", jwt_sub="admin-gui-probe", client_ip="192.168.122.78"
    )
    assert user == UNATTRIBUTED


@pytest.mark.asyncio
async def test_log_request_does_not_persist_envoy_wasm(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}

    async def _enq(doc):
        captured["doc"] = doc

    monkeypatch.setattr("sidecar.app.classifier_io._enqueue_mongo_doc", _enq)
    monkeypatch.setattr(
        "sidecar.app.policy.source_identity.resolve_source",
        AsyncMock(
            return_value=SourceBinding(
                device_id="dev-1",
                hostname="WIN11-01",
                os_user="Administrateur",
                client_ip="192.168.122.21",
            )
        ),
    )
    await log_request(
        "https://evil.example/",
        0.9,
        None,
        0.9,
        "block",
        user_id="envoy-wasm",
        client_ip="192.168.122.21",
        reason="blocklisted",
    )
    doc = captured["doc"]
    assert doc["user_id"] == r"WIN11-01\Administrateur"
    assert doc["user_id"] != "envoy-wasm"
    assert doc["source_hostname"] == "WIN11-01"
    assert doc["os_user"] == "Administrateur"
    assert doc["device_id"] == "dev-1"
    assert doc["client_ip"] == "192.168.122.21"
    assert doc["classifier_sub"] == "envoy-wasm"


@pytest.mark.asyncio
async def test_log_request_probe_sub_unattributed(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}

    async def _enq(doc):
        captured["doc"] = doc

    monkeypatch.setattr("sidecar.app.classifier_io._enqueue_mongo_doc", _enq)
    monkeypatch.setattr(
        "sidecar.app.policy.source_identity.resolve_source",
        AsyncMock(return_value=SourceBinding(client_ip="172.18.0.1")),
    )
    await log_request(
        "https://example.test/",
        0.1,
        None,
        0.1,
        "allow",
        user_id="google-dz-cls",
        client_ip="172.18.0.1",
    )
    doc = captured["doc"]
    assert doc["user_id"] == UNATTRIBUTED
    assert doc["classifier_sub"] == "google-dz-cls"


@pytest.mark.asyncio
async def test_attach_source_fields_shape() -> None:
    fields = await attach_source_fields(
        tenant_id="global", jwt_sub="envoy-wasm", client_ip=None
    )
    assert fields["user_id"] == UNATTRIBUTED
    assert fields["classifier_sub"] == "envoy-wasm"


@pytest.mark.asyncio
async def test_policy_preamble_logs_enriched_source(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    """Preamble still logs HOST\\account when classify already bound the source."""
    from fastapi import BackgroundTasks

    from sidecar.app import classifier
    from sidecar.app.models import ClassifyRequest
    from sidecar.app.policy.deps import set_classifier_facade
    from sidecar.app.policy.models import PolicyOutcome
    from sidecar.app.policy.service import PolicyService
    from sidecar.app.auth import Identity

    set_classifier_facade(classifier)
    ja3 = next(iter(classifier.THREAT_INTEL_JA3_SET))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    bt = BackgroundTasks()
    decision = await PolicyService.evaluate_preamble(
        url="https://example.com/path",
        safe_url="https://example.com/path",
        method="GET",
        ja3_hash=ja3,
        user_id=r"WIN11-01\Administrateur",
        peer_ip="192.168.122.21",
        identity=Identity(tenant_id="global", user_id="tester", claims={}, roles=[]),
        classify_request=ClassifyRequest(url="https://example.com/path", method="GET"),
        background_tasks=bt,
        _timing=None,
    )
    assert decision.outcome == PolicyOutcome.BLOCK
    logged = False
    for task in bt.tasks:
        kw = getattr(task, "kwargs", None) or {}
        if kw.get("user_id") == r"WIN11-01\Administrateur":
            logged = True
            assert kw.get("client_ip") == "192.168.122.21"
    assert logged is True


@pytest.mark.asyncio
async def test_record_heartbeat_last_ip_and_source_map(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app.pilot import store

    coll = MagicMock()
    coll.find_one = AsyncMock(
        return_value={"device_id": "dev-1", "tenant_id": "global", "hostname": "WIN11-01"}
    )
    coll.update_one = AsyncMock(return_value=MagicMock(modified_count=1, matched_count=1))
    monkeypatch.setattr(store, "_endpoints_coll", lambda: coll)
    remembered: dict = {}

    async def _remember(tenant_id, ip, binding):
        remembered["tenant_id"] = tenant_id
        remembered["ip"] = ip
        remembered["binding"] = binding

    monkeypatch.setattr("sidecar.app.policy.source_identity.remember_source", _remember)

    ok = await store.record_heartbeat(
        device_id="dev-1",
        tenant_id="global",
        last_ip="192.168.122.21",
        hostname="WIN11-01",
        os_user="Administrateur",
    )
    assert ok is True
    fields = coll.update_one.await_args.args[1]["$set"]
    assert fields["last_ip"] == "192.168.122.21"
    assert fields["hostname"] == "WIN11-01"
    assert fields["os_user"] == "Administrateur"
    assert remembered["ip"] == "192.168.122.21"
    assert remembered["binding"].os_user == "Administrateur"
    assert remembered["binding"].hostname == "WIN11-01"
