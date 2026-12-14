"""W2-PF29: Attempt 13 findings N27 (category /classify) and N25b (disk-backed lag).

N27: Wasm BlockExact for category domains always forwards to sidecar /classify for the
block page; /classify never checked category_domain_index_key, so Lite category blocks
were allow|allow_list / allow|default_allow on the request path.

N25b: after LeaderLockRenewalFailed demoted the background leader mid-Redis-outage,
swg_edge_snapshot_change_lag_seconds froze because only the leader task refreshed it.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import time
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import auth as auth_mod
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app.categories import service as category_service
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.licensing import guard
from sidecar.app.licensing import store as license_store
from sidecar.app.licensing.keys import category_domain_index_key
from sidecar.app.licensing.schema import Feature, LicenseContext, LicensePayload, LicenseStatus
from sidecar.app.models import ClassifyRequest
from sidecar.app.policy.deps import set_classifier_facade
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.service import PolicyService
from sidecar.app.workers import edge_policy_snapshot as edge_worker
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_pf28_edge_coverage import OutageRedis, _lag, _lite_context


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _policy_jwt_keys(jwt_key_paths):
    yield


@pytest.fixture(autouse=True)
def _wire_classifier_facade():
    set_classifier_facade(classifier)
    yield


async def _passthrough_redis_call(fn, *args, **kwargs):
    return await fn(*args, **kwargs)


def _identity() -> auth_mod.Identity:
    return auth_mod.Identity(tenant_id="global", user_id="tester", claims={}, roles=[])


def _request(url: str, method: str = "GET") -> ClassifyRequest:
    return ClassifyRequest(url=url, method=method)


def _base_kwargs(*, url: str, method: str = "GET") -> dict:
    safe = classifier.sanitize_url_for_logging(url)
    return {
        "url": url,
        "safe_url": safe,
        "method": method,
        "ja3_hash": "",
        "user_id": "tester",
        "peer_ip": "127.0.0.1",
        "identity": _identity(),
        "classify_request": _request(url, method),
        "background_tasks": BackgroundTasks(),
        "_timing": None,
    }


def _business_without_categories() -> LicenseContext:
    now = int(time.time())
    payload = LicensePayload(
        lic_id="lic-no-categories",
        deployment_id="dep-test",
        issued_at=now - 60,
        expires_at=now + 86400,
        max_users=50,
        enabled_features=[Feature.DLP_SCANNING.value],
        pack_type="business",
        jti="jti-no-categories-pf29",
    )
    return LicenseContext(status=LicenseStatus.ACTIVE, payload=payload, verified_at=now, message="active")


@pytest.fixture
def category_classify_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Lite-edition Redis + policy stack for /classify category checks."""
    from sidecar.app.redis_call import circuit_breaker
    from sidecar.app.policy import repository

    def _close_breaker():
        circuit_breaker._set_state(circuit_breaker.CLOSED)
        circuit_breaker.failure_count = 0
        circuit_breaker.last_failure_time = 0.0
        circuit_breaker.open_until = 0.0

    _close_breaker()

    redis_fake = FakeRedis()
    # example.net is allow-listed (matches Attempt 13 live evidence).
    redis_fake.sets["tenant:global:swg:whitelist"] = {"example.net"}

    monkeypatch.setattr(database_mod, "redis_client", redis_fake)
    monkeypatch.setattr(config_mod, "SWG_LICENSE_ENFORCE", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", False)
    # Disk fallback (.category_domains.json / .pending_since.json) under a writable tmp dir.
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    monkeypatch.setattr(config_mod, "BRAND_LOOKALIKE_ENABLED", False)
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough_redis_call))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(repository, "is_blocklist_domain_live", AsyncMock(return_value=False))

    async def _lite(*_a, **_k):
        return _lite_context()

    monkeypatch.setattr(guard, "get_license_context", _lite)
    monkeypatch.setattr(license_store, "resolve_license_context", _lite)

    # Batch results from FakeRedis so allow-list / override match Attempt 13 precedence.
    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        from sidecar.app.classifier_utils import extract_hostname, normalize_hostname_idna

        host = normalize_hostname_idna(extract_hostname(url) or "")
        tid = (tenant_id or "global").strip() or "global"
        blocklisted = host in redis_fake.sets.get(f"tenant:{tid}:swg:blocklist", set())
        whitelisted = False
        if include_whitelist:
            whitelisted = host in redis_fake.sets.get(f"tenant:{tid}:swg:whitelist", set())
        override = redis_fake.hashes.get(f"tenant:{tid}:swg:overrides", {}).get(host)
        return repository.PolicyRedisBatch(
            domain_blocklisted=blocklisted,
            domain_whitelisted=whitelisted,
            override=override,
        )

    monkeypatch.setattr(repository.PolicyRedisBatch, "load", classmethod(_load))
    yield redis_fake
    _close_breaker()


# ---------------------------------------------------------------------------
# N27: category blocking on /classify (HTTP + CONNECT)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_n27_classify_blocks_allowlisted_host_on_get_and_connect(category_classify_env) -> None:
    """Attempt 13 2c: example.net in a category must block on GET and CONNECT via /classify."""
    await category_service.add_domains_to_category("global", "qa13cat", ["example.net"])

    for method in ("GET", "CONNECT"):
        decision = await PolicyService.evaluate_preamble(
            **_base_kwargs(url="https://example.net/", method=method)
        )
        assert decision.outcome == PolicyOutcome.BLOCK, method
        assert decision.response["verdict"] == "block", method
        assert decision.response["reason"] == "category_blocked", method
        assert decision.response["decided_by"] == "category", method
        assert decision.response.get("ai_used") is False, method
        assert decision.hit_type == "category_block", method
        assert decision.response.get("block_html"), method
        assert decision.response.get("decided_by") == "category"


@pytest.mark.asyncio
async def test_n27_classify_blocks_unlisted_host(category_classify_env) -> None:
    await category_service.add_domains_to_category("global", "qa13cat", ["qa13-unlisted.example"])
    decision = await PolicyService.evaluate_preamble(
        **_base_kwargs(url="https://qa13-unlisted.example/", method="GET")
    )
    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.response["verdict"] == "block"
    assert decision.response["decided_by"] == "category"
    assert decision.response["reason"] == "category_blocked"
    assert decision.hit_type == "category_block"


@pytest.mark.asyncio
async def test_n27_explicit_allow_override_wins_over_category(category_classify_env) -> None:
    redis_fake = category_classify_env
    await category_service.add_domains_to_category("global", "qa13cat", ["example.net"])
    redis_fake.hashes.setdefault("tenant:global:swg:overrides", {})["example.net"] = "allow"

    decision = await PolicyService.evaluate_preamble(**_base_kwargs(url="https://example.net/"))
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.hit_type == "override_allow"
    assert decision.response.get("decided_by") == "override"


@pytest.mark.asyncio
async def test_n27_signed_licence_without_category_blocking_skips_enforcement(
    category_classify_env, monkeypatch
) -> None:
    await category_service.add_domains_to_category("global", "qa13cat", ["example.net"])

    async def _no_cats(*_a, **_k):
        return _business_without_categories()

    monkeypatch.setattr(guard, "get_license_context", _no_cats)
    monkeypatch.setattr(license_store, "resolve_license_context", _no_cats)
    monkeypatch.setattr(category_service, "get_license_context", _no_cats, raising=False)

    decision = await PolicyService.evaluate_preamble(**_base_kwargs(url="https://example.net/"))
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.hit_type != "category_block"
    assert decision.response.get("decided_by") != "category"


@pytest.mark.asyncio
async def test_n27_clear_category_preserves_domain_still_in_another_category(
    category_classify_env,
) -> None:
    redis_fake = category_classify_env
    await category_service.add_domains_to_category("global", "gambling", ["shared.example", "only-g.example"])
    await category_service.add_domains_to_category("global", "phishing", ["shared.example", "only-p.example"])

    index = category_domain_index_key(tenant_id="global", lic_id="open-core")
    assert "shared.example" in redis_fake.sets[index]
    assert "only-g.example" in redis_fake.sets[index]

    await category_service.clear_category("global", "gambling")
    assert "only-g.example" not in redis_fake.sets.get(index, set())
    assert "shared.example" in redis_fake.sets.get(index, set()), (
        "shared.example must stay in the fast-path index while phishing still holds it"
    )
    assert "only-p.example" in redis_fake.sets.get(index, set())

    await category_service.clear_category("global", "phishing")
    assert "shared.example" not in redis_fake.sets.get(index, set())
    assert "only-p.example" not in redis_fake.sets.get(index, set())


@pytest.mark.asyncio
async def test_n27_category_is_accepted_decided_by() -> None:
    from sidecar.app.classifier_io import DECIDED_BY_VALUES, normalize_decided_by

    assert "category" in DECIDED_BY_VALUES
    assert normalize_decided_by("category") == "category"


# ---------------------------------------------------------------------------
# N25b: disk-backed lag survives Redis outage + leader demotion
# ---------------------------------------------------------------------------


@pytest.fixture
def lag_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.redis_call import circuit_breaker

    def _close():
        circuit_breaker._set_state(circuit_breaker.CLOSED)
        circuit_breaker.failure_count = 0
        circuit_breaker.last_failure_time = 0.0
        circuit_breaker.open_until = 0.0

    _close()
    monkeypatch.setattr(config_mod, "EDGE_POLICY_ENABLED", True)
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(tmp_path))
    redis_fake = OutageRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis_fake)
    sb._lag_oldest_uncovered.clear()
    sb._lag_first_seen_behind.clear()
    yield redis_fake, tmp_path
    sb._lag_oldest_uncovered.clear()
    sb._lag_first_seen_behind.clear()
    _close()


@pytest.mark.asyncio
async def test_n25b_worker_b_ticks_lag_from_disk_after_leader_demotion(
    lag_env, monkeypatch
) -> None:
    """Worker A notes a change; Redis dies; leader demotes; worker B (empty memory) ages past 60 s."""
    redis_fake, policy_dir = lag_env
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])

    await redis_fake.set("tenant:global:swg:policy_generation", "10")
    await sb.raise_covered_change_number("global", 9)

    # Worker A accepts the change and persists the pending-since marker.
    await sb.note_pending_list_change("global")
    pending_path = policy_dir / ".pending_since.json"
    assert pending_path.is_file(), "note_pending_list_change must write .pending_since.json"
    marker = json.loads(pending_path.read_text(encoding="utf-8"))
    assert marker["oldest_ts"] == pytest.approx(clock["t"], abs=0.01)

    # Simulate Redis outage + background leader demotion (Attempt 13 at t+10 s).
    redis_fake.down = True
    monkeypatch.setattr(database_mod, "background_leader", False)

    # Worker B: empty process-local lag memory (different gunicorn worker).
    sb._lag_oldest_uncovered.clear()
    sb._lag_first_seen_behind.clear()

    clock["t"] += 10.0
    await sb.refresh_change_lag_metric("global")
    assert _lag() >= 10.0 - 0.01, _lag()

    clock["t"] += 55.0  # total +65 s
    await sb.refresh_change_lag_metric("global")
    assert _lag() >= 65.0 - 0.01, f"lag froze under {_lag()} after leader demotion"

    clock["t"] += 25.0  # total +90 s
    await sb.refresh_change_lag_metric("global")
    assert _lag() >= 90.0 - 0.01, _lag()

    # Redis recovers with covered == gen: clear disk marker and reset gauge.
    redis_fake.down = False
    from sidecar.app.redis_call import circuit_breaker

    circuit_breaker._set_state(circuit_breaker.CLOSED)
    circuit_breaker.failure_count = 0
    circuit_breaker.open_until = 0.0
    await sb.raise_covered_change_number("global", 10)
    await sb.refresh_change_lag_metric("global")
    assert _lag() == pytest.approx(0.0, abs=0.01)
    assert not pending_path.exists(), ".pending_since.json must be unlinked when covered"


@pytest.mark.asyncio
async def test_n25b_second_change_does_not_reset_disk_oldest(lag_env, monkeypatch) -> None:
    redis_fake, policy_dir = lag_env
    clock = {"t": 1_700_000_000.0}
    monkeypatch.setattr(sb.time, "time", lambda: clock["t"])
    await redis_fake.set("tenant:global:swg:policy_generation", "1")
    await sb.note_pending_list_change("global")
    first = clock["t"]
    clock["t"] += 12.0
    await redis_fake.incr("tenant:global:swg:policy_generation")
    await sb.note_pending_list_change("global")
    marker = json.loads((policy_dir / ".pending_since.json").read_text(encoding="utf-8"))
    assert marker["oldest_ts"] == pytest.approx(first, abs=0.01)


def test_n25b_edge_change_lag_loop_registered_independently_of_leader() -> None:
    """main.py must start _edge_change_lag_loop for role workers, not only while leader."""
    from sidecar.app import main as main_mod

    src = inspect.getsource(main_mod.lifespan)
    assert "_edge_change_lag_loop" in src
    assert "refresh_change_lag_metric" in src
    # Must not be cancelled on leader demotion.
    assert "edge_change_lag" not in main_mod._LEADER_BACKGROUND_TASK_NAMES
    assert "EDGE_POLICY_ENABLED" in src
    assert "runs_leader_jobs(role)" in src
    # Cadence matches the leader snapshot tick (5 s).
    assert "_LAG_REFRESH_SECONDS" in src or "5.0" in src
    # The loop must not gate on holding the background leader lock.
    loop_chunk = src.split("async def _edge_change_lag_loop")[1].split("create_tracked_task")[0]
    assert "background_leader" not in loop_chunk


# ---------------------------------------------------------------------------
# W2-PF29 r2: Redis raise / circuit-open fallback / read-only disk (P1/P2/P4)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_redis_connection_error_falls_back_to_disk_for_known_category(
    category_classify_env, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """sismember ConnectionError (circuit still CLOSED) must not 500 /classify.

    Warm licence cache: resolve_license_context is already stubbed by the fixture.
    Domain present in ``.category_domains.json`` must still block via disk fallback.
    """
    import redis.exceptions

    from sidecar.app.redis_call import circuit_breaker

    redis_fake = category_classify_env
    await category_service.add_domains_to_category("global", "qa13cat", ["example.net"])
    disk = tmp_path / ".category_domains.json"
    assert disk.is_file(), "add_domains_to_category must warm the disk fallback"
    assert "example.net" in json.loads(disk.read_text(encoding="utf-8"))["domains"]

    async def _boom_sismember(key: str, member: str):
        raise redis.exceptions.ConnectionError("redis down")

    monkeypatch.setattr(redis_fake, "sismember", _boom_sismember)
    assert circuit_breaker.state == circuit_breaker.CLOSED

    decision = await PolicyService.evaluate_preamble(**_base_kwargs(url="https://example.net/"))
    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.response["verdict"] == "block"
    assert decision.response["decided_by"] == "category"
    assert decision.response["reason"] == "category_blocked"
    # Circuit may have recorded the failure, but the request path must not raise.
    assert circuit_breaker.state == circuit_breaker.CLOSED


@pytest.mark.asyncio
async def test_p1_redis_connection_error_non_category_continues_without_500(
    category_classify_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ConnectionError on SISMEMBER must not 500 allow-listed non-category hosts."""
    import redis.exceptions

    redis_fake = category_classify_env
    # Warm disk with an unrelated category domain only.
    await category_service.add_domains_to_category("global", "qa13cat", ["other-blocked.example"])

    async def _boom_sismember(key: str, member: str):
        raise redis.exceptions.ConnectionError("redis down")

    monkeypatch.setattr(redis_fake, "sismember", _boom_sismember)

    decision = await PolicyService.evaluate_preamble(**_base_kwargs(url="https://example.net/"))
    assert decision.outcome == PolicyOutcome.ALLOW
    assert decision.response.get("decided_by") != "category"
    assert decision.hit_type != "category_block"


@pytest.mark.asyncio
async def test_p2_circuit_open_known_category_still_blocks_via_disk(
    category_classify_env, tmp_path: Path
) -> None:
    """Open Redis circuit: known category domains still block; others are unaffected."""
    from sidecar.app.redis_call import circuit_breaker

    await category_service.add_domains_to_category("global", "qa13cat", ["example.net"])
    assert "example.net" in json.loads(
        (tmp_path / ".category_domains.json").read_text(encoding="utf-8")
    )["domains"]

    circuit_breaker._set_state(circuit_breaker.OPEN)
    circuit_breaker.open_until = time.monotonic() + 60.0

    blocked = await PolicyService.evaluate_preamble(**_base_kwargs(url="https://example.net/"))
    assert blocked.outcome == PolicyOutcome.BLOCK
    assert blocked.response["verdict"] == "block"
    assert blocked.response["decided_by"] == "category"

    # Non-category allow-listed host (add whitelist entry; not on disk fallback).
    category_classify_env.sets["tenant:global:swg:whitelist"].add("allowed-only.example")
    allowed = await PolicyService.evaluate_preamble(
        **_base_kwargs(url="https://allowed-only.example/")
    )
    assert allowed.outcome == PolicyOutcome.ALLOW
    assert allowed.response.get("decided_by") != "category"


@pytest.mark.asyncio
async def test_p4_read_only_policy_dir_disk_helpers_do_not_raise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read-only EDGE_POLICY_DIR: pending-since + category disk fallback never raise."""
    import os

    policy_dir = tmp_path / "ro-policy"
    policy_dir.mkdir()
    monkeypatch.setattr(config_mod, "EDGE_POLICY_DIR", str(policy_dir))
    os.chmod(policy_dir, 0o555)
    try:
        sb._write_disk_pending_since("global", 1_700_000_000.0)
        sb._unlink_disk_pending_since("global")
        category_service._write_category_domains_disk("global", ["a.example", "b.example"])
        assert category_service._read_category_domains_disk("global") == set()
    finally:
        os.chmod(policy_dir, 0o755)
