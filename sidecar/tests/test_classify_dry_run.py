"""W3-C1 F-105: POST /admin/classify/test dry-runs a real decision; no Activity/cache/coalesce writes."""

from __future__ import annotations

from typing import Any, Callable
from unittest.mock import AsyncMock

import pytest
from fastapi import BackgroundTasks
from fastapi.testclient import TestClient

from sidecar.app import admin_identity
from sidecar.app import admin_rate_limit as rl_mod
from sidecar.app import appeal_tokens
from sidecar.app import block_page
from sidecar.app import classifier
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app import rbi_service
from sidecar.app import warn_proceed
from sidecar.app.auth import Identity
from sidecar.app.auth import get_tenant_key
from sidecar.app.classifier_utils import threat_feed_hash
from sidecar.app.edge_policy import suffix_table
from sidecar.app.policy import service as policy_service_mod
from sidecar.app.policy.cache_invalidation import format_cached_score
from sidecar.app.policy.deps import set_classifier_facade
from sidecar.app.policy.models import PolicyOutcome
from sidecar.app.policy.service import PolicyService
from sidecar.tests.conftest import FakeRedis
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_logs_api import _mint_bearer, _patch_lifespan_deps
from sidecar.tests.test_policy_service import _base_kwargs


@pytest.fixture(autouse=True)
def _policy_jwt_keys(jwt_key_paths):
    yield


@pytest.fixture(autouse=True)
def _wire_classifier_facade() -> None:
    set_classifier_facade(classifier)


@pytest.fixture(autouse=True)
def _batch_from_classifier_mocks(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.policy import repository

    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())

    async def _passthrough(fn, *args, **kwargs):
        return await fn(*args, **kwargs)

    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_passthrough))

    async def _val(name: str, default):
        fn = getattr(classifier, name, None)
        return await fn() if isinstance(fn, AsyncMock) else default

    async def _load(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        return repository.PolicyRedisBatch(
            domain_blocklisted=await _val("is_blocklisted", False),
            domain_whitelisted=await _val("is_whitelisted", False) if include_whitelist else False,
            override=await _val("get_override", None),
        )

    monkeypatch.setattr(repository.PolicyRedisBatch, "load", classmethod(_load))
    yield


class _CountingCounter:
    def __init__(self, sink: list[str], name: str = "inc") -> None:
        self._sink = sink
        self._name = name

    def labels(self, **_kwargs):
        return self

    def inc(self, *_args, **_kwargs):
        self._sink.append(self._name)


def _install_dry_run_side_effect_spies(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Spies for every dry-run side effect the CTO forbids (metrics, Activity, RBI, appeals)."""
    metric_incs: list[str] = []
    hit_types: list[str] = []
    cache_hits: list[str] = []
    appeal_calls: list[str] = []
    rbi_refresh_calls: list[str] = []
    block_html_calls: list[str] = []

    monkeypatch.setattr(policy_service_mod, "total_requests", _CountingCounter(metric_incs, "total"))
    monkeypatch.setattr(policy_service_mod, "verdict_counter", _CountingCounter(metric_incs, "verdict"))
    monkeypatch.setattr(policy_service_mod, "_record_policy_hit", lambda h: hit_types.append(h))
    monkeypatch.setattr(policy_service_mod, "_record_cache_hit", lambda h: cache_hits.append(h))

    log = AsyncMock()
    monkeypatch.setattr(classifier, "log_and_update_wildcard", log)
    write = AsyncMock()
    monkeypatch.setattr(PolicyService, "write_cache", write)

    create = AsyncMock(return_value={"status": "ok", "connect_url": "https://rbi.example/hop"})
    begin = AsyncMock(return_value={"status": "ok", "connect_url": "https://rbi.example/hop"})
    monkeypatch.setattr(rbi_service, "create_or_reuse_saas_rbi_session", create)
    # W3-R1 renames the launch helper; mock both so merge stays green either way.
    monkeypatch.setattr(rbi_service, "begin_saas_rbi_launch", begin, raising=False)
    remember = AsyncMock()
    monkeypatch.setattr("sidecar.app.rbi_pending.remember_rbi_launch", remember, raising=False)

    real_issue = appeal_tokens.issue_appeal_token

    def _issue(*args, **kwargs):
        appeal_calls.append("issue")
        return real_issue(*args, **kwargs)

    monkeypatch.setattr(appeal_tokens, "issue_appeal_token", _issue)
    monkeypatch.setattr(block_page, "issue_appeal_token", _issue, raising=False)

    real_refresh = block_page._refresh_rbi_availability_cache_sync

    def _refresh(*args, **kwargs):
        rbi_refresh_calls.append("refresh")
        return real_refresh(*args, **kwargs)

    monkeypatch.setattr(block_page, "_refresh_rbi_availability_cache_sync", _refresh)

    real_block = classifier._block_payload

    def _block_payload(*args, **kwargs):
        out = real_block(*args, **kwargs)
        if isinstance(out, dict) and out.get("block_html"):
            block_html_calls.append("html")
        return out

    monkeypatch.setattr(classifier, "_block_payload", _block_payload)

    return {
        "metric_incs": metric_incs,
        "hit_types": hit_types,
        "cache_hits": cache_hits,
        "log": log,
        "write": write,
        "create": create,
        "begin": begin,
        "remember": remember,
        "appeal_calls": appeal_calls,
        "rbi_refresh_calls": rbi_refresh_calls,
        "block_html_calls": block_html_calls,
    }


def _assert_dry_run_clean(spies: dict[str, Any], tasks: BackgroundTasks) -> None:
    assert spies["metric_incs"] == []
    assert spies["hit_types"] == []
    assert spies["cache_hits"] == []
    assert spies["log"].await_count == 0
    assert spies["write"].await_count == 0
    assert spies["create"].await_count == 0
    assert spies["begin"].await_count == 0
    assert spies["remember"].await_count == 0
    assert spies["appeal_calls"] == []
    assert spies["rbi_refresh_calls"] == []
    assert spies["block_html_calls"] == []
    assert list(getattr(tasks, "tasks", [])) == []


@pytest.mark.asyncio
async def test_dry_run_block_list_writes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=True))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    spies = _install_dry_run_side_effect_spies(monkeypatch)

    tasks = BackgroundTasks()
    kwargs = _base_kwargs(url="https://phish.test/login")
    kwargs["background_tasks"] = tasks
    decision = await PolicyService.decide(**kwargs, dry_run=True)

    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.response.get("decided_by") == "block_list" or decision.hit_type == "blocklist"
    assert "block_html" not in (decision.response or {})
    _assert_dry_run_clean(spies, tasks)


def test_admin_classify_test_route_block_list(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=True))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    set_classifier_facade(classifier)

    async def _editor():
        return Identity(
            tenant_id="global",
            user_id="samira",
            claims={"email": "samira@example.com"},
            roles=["policy_editor"],
        )

    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _editor
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/admin/classify/test", json={"url": "https://phish.test/"})
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] == "block"
    assert body["decided_by"] == "block_list"
    assert body["ai_used"] is False


def test_admin_classify_test_requires_policy_editor(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())

    async def _auditor():
        return Identity(
            tenant_id="global",
            user_id="nadia",
            claims={"email": "nadia@example.com"},
            roles=["auditor"],
        )

    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _auditor
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/admin/classify/test", json={"url": "https://example.com/"})
    finally:
        app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)
    assert r.status_code == 403


def _override_editor() -> None:
    async def _editor():
        return Identity(
            tenant_id="global",
            user_id="samira",
            claims={"email": "samira@example.com"},
            roles=["policy_editor"],
        )

    app_main.app.dependency_overrides[admin_identity.get_admin_identity] = _editor


def _clear_editor() -> None:
    app_main.app.dependency_overrides.pop(admin_identity.get_admin_identity, None)


def _stub_unknown_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(classifier, "log_and_update_wildcard", AsyncMock())
    set_classifier_facade(classifier)


def test_admin_classify_test_unknown_lite_says_not_on_any_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Lite / AI off: undecided host is allow · not on any list (same gate as classifier_routes)."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    _stub_unknown_lists(monkeypatch)
    _override_editor()
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/admin/classify/test", json={"url": "https://unknown.example/"})
    finally:
        _clear_editor()
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] == "allow"
    assert body["decided_by"] == "default_allow"
    assert body["reason"] == "not_on_any_list"
    assert body["ai_used"] is False


def test_admin_classify_test_unknown_ai_on_says_would_be_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    """Community / AI on: undecided host must not claim Allow; never call the AI from dry-run."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", False)
    _stub_unknown_lists(monkeypatch)
    ml = AsyncMock(side_effect=AssertionError("dry-run must not call ML"))
    monkeypatch.setattr("sidecar.app.classifier_routes.ClassifyService.run_ml_scoring", ml, raising=False)
    monkeypatch.setattr(classifier, "run_ml_scoring", ml, raising=False)
    _override_editor()
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/admin/classify/test", json={"url": "https://unknown.example/"})
    finally:
        _clear_editor()
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] != "allow"
    assert body["decided_by"] == "would_be_checked_by_ai"
    assert body["reason"] == "would_be_checked_by_ai"
    assert body["ai_used"] is False
    assert ml.await_count == 0


@pytest.mark.asyncio
async def test_dry_run_rbi_override_has_no_side_effects(monkeypatch: pytest.MonkeyPatch) -> None:
    """Dry-run of an rbi override: verdict shape only — no session, pending launch, metrics, Activity, cache."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value="rbi"))
    spies = _install_dry_run_side_effect_spies(monkeypatch)

    tasks = BackgroundTasks()
    kwargs = _base_kwargs(url="https://saas.example/")
    kwargs["background_tasks"] = tasks
    decision = await PolicyService.decide(**kwargs, dry_run=True)

    assert decision.response.get("verdict") == "rbi"
    assert decision.response.get("decided_by") == "override"
    assert "block_html" not in (decision.response or {})
    _assert_dry_run_clean(spies, tasks)


@pytest.mark.asyncio
async def test_dry_run_pilot_demo_rbi_has_no_side_effects(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "PILOT_DEMO_RBI", True)
    monkeypatch.setattr(config_mod, "PILOT_DEMO_RBI_MARKER", "pilot-demo-rbi")
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    spies = _install_dry_run_side_effect_spies(monkeypatch)

    tasks = BackgroundTasks()
    kwargs = _base_kwargs(url="https://example.com/pilot-demo-rbi")
    kwargs["background_tasks"] = tasks
    decision = await PolicyService.decide(**kwargs, dry_run=True)

    assert decision.response.get("verdict") == "rbi"
    assert decision.hit_type == "pilot_demo_rbi"
    assert "block_html" not in (decision.response or {})
    _assert_dry_run_clean(spies, tasks)


def _setup_case_block_list(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=True))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    return {"url": "https://phish.test/", "expect_outcome": PolicyOutcome.BLOCK, "expect_hit": "blocklist"}


def _setup_case_allow_list(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=True))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    return {"url": "https://safe.example/", "expect_outcome": PolicyOutcome.ALLOW, "expect_hit": "whitelist"}


def _setup_case_suffix_allow(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    # W11 s07a round 2: the classify suffix branch reads the match (base and class); a dedicated one reads no end time.
    monkeypatch.setattr(suffix_table, "lookup_allow_match", lambda _h: suffix_table.SuffixMatch(
        verdict=0, cdn_class=0, suffix_len=len("googlevideo.com"), suffix="googlevideo.com"))
    monkeypatch.setattr(suffix_table, "lookup_block", lambda _h: False)
    return {"url": "https://cdn.googlevideo.com/", "expect_outcome": PolicyOutcome.ALLOW, "expect_hit": "suffix_allow"}


def _setup_case_override_allow(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value="allow"))
    return {"url": "https://forced-allow.example/", "expect_outcome": PolicyOutcome.ALLOW, "expect_hit": "override_allow"}


def _setup_case_override_block(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value="block"))
    return {"url": "https://forced-block.example/", "expect_outcome": PolicyOutcome.BLOCK, "expect_hit": "override_block"}


def _setup_case_override_rbi(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value="rbi"))
    return {"url": "https://saas.example/", "expect_outcome": PolicyOutcome.ALLOW, "expect_hit": "override_rbi"}


def _setup_case_cache_hit(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    url = "https://cached-allow.example/"
    fake = FakeRedis()
    fake.kv[get_tenant_key(f"cache:{threat_feed_hash(url)}")] = format_cached_score(0, 0.05)
    monkeypatch.setattr(database_mod, "redis_client", fake)
    return {"url": url, "expect_outcome": PolicyOutcome.ALLOW, "expect_hit": "cache_allow"}


def _setup_case_plane(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(
        policy_service_mod,
        "destination_is_management_plane",
        AsyncMock(return_value=True),
    )
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    return {
        "url": "http://10.0.1.50:8080/",
        "expect_outcome": PolicyOutcome.BLOCK,
        "expect_hit": "plane_isolation",
    }


def _setup_case_ja3(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    ja3 = next(iter(classifier.THREAT_INTEL_JA3_SET))
    return {
        "url": "https://ja3.example/",
        "ja3_hash": ja3,
        "expect_outcome": PolicyOutcome.BLOCK,
        "expect_hit": "ja3",
    }


def _setup_case_proceed(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(warn_proceed, "has_proceed", AsyncMock(return_value=True))
    return {
        "url": "https://warned.example/",
        "proceed_accepted": True,
        "expect_outcome": PolicyOutcome.ALLOW,
        "expect_hit": warn_proceed.ACCEPTED_REASON,
    }


def _setup_case_pilot_demo(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(config_mod, "PILOT_DEMO_RBI", True)
    monkeypatch.setattr(config_mod, "PILOT_DEMO_RBI_MARKER", "pilot-demo-rbi")
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    return {
        "url": "https://example.com/pilot-demo-rbi",
        "expect_outcome": PolicyOutcome.ALLOW,
        "expect_hit": "pilot_demo_rbi",
    }


def _setup_case_undecided(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    return {
        "url": "https://unknown.example/",
        "expect_outcome": PolicyOutcome.UNKNOWN,
        "expect_hit": None,
    }


_DRY_RUN_OUTCOME_CASES: list[tuple[str, Callable[[pytest.MonkeyPatch], dict[str, Any]]]] = [
    ("block_list", _setup_case_block_list),
    ("allow_list", _setup_case_allow_list),
    ("suffix_allow", _setup_case_suffix_allow),
    ("override_allow", _setup_case_override_allow),
    ("override_block", _setup_case_override_block),
    ("override_rbi", _setup_case_override_rbi),
    ("cache_hit", _setup_case_cache_hit),
    ("plane", _setup_case_plane),
    ("ja3", _setup_case_ja3),
    ("proceed", _setup_case_proceed),
    ("pilot_demo", _setup_case_pilot_demo),
    ("undecided", _setup_case_undecided),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("case_name,setup", _DRY_RUN_OUTCOME_CASES, ids=[c[0] for c in _DRY_RUN_OUTCOME_CASES])
async def test_dry_run_outcomes_have_no_side_effects(
    monkeypatch: pytest.MonkeyPatch,
    case_name: str,
    setup: Callable[[pytest.MonkeyPatch], dict[str, Any]],
) -> None:
    """Every dry-run outcome: no metrics, policy-hit, Activity, cache write, RBI, appeal, or block_html."""
    case = setup(monkeypatch)
    spies = _install_dry_run_side_effect_spies(monkeypatch)
    tasks = BackgroundTasks()
    kwargs = _base_kwargs(url=case["url"], ja3_hash=case.get("ja3_hash", ""))
    kwargs["background_tasks"] = tasks
    decide_kwargs: dict[str, Any] = {"dry_run": True}
    if "proceed_accepted" in case:
        decide_kwargs["proceed_accepted"] = case["proceed_accepted"]
    decision = await PolicyService.decide(**kwargs, **decide_kwargs)

    assert decision.outcome == case["expect_outcome"], case_name
    if case["expect_hit"] is not None:
        assert decision.hit_type == case["expect_hit"], case_name
    resp = decision.response if isinstance(decision.response, dict) else {}
    assert "block_html" not in resp, case_name
    _assert_dry_run_clean(spies, tasks)


@pytest.mark.asyncio
@pytest.mark.parametrize("ml_disabled,expect_verdict,expect_decided", [
    (True, "allow", "default_allow"),
    (False, "would_be_checked_by_ai", "would_be_checked_by_ai"),
])
async def test_dry_run_undecided_lite_and_ai_on_have_no_side_effects(
    monkeypatch: pytest.MonkeyPatch,
    ml_disabled: bool,
    expect_verdict: str,
    expect_decided: str,
) -> None:
    """Admin dry-run for undecided: Lite allow / AI-on honesty — still zero side effects."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", FakeRedis())
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", ml_disabled)
    _stub_unknown_lists(monkeypatch)
    spies = _install_dry_run_side_effect_spies(monkeypatch)
    ml = AsyncMock(side_effect=AssertionError("dry-run must not call ML"))
    monkeypatch.setattr("sidecar.app.classifier_routes.ClassifyService.run_ml_scoring", ml, raising=False)
    monkeypatch.setattr(classifier, "run_ml_scoring", ml, raising=False)
    _override_editor()
    try:
        with TestClient(app_main.app) as client:
            r = client.post("/admin/classify/test", json={"url": "https://unknown.example/"})
    finally:
        _clear_editor()
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] == expect_verdict
    assert body["decided_by"] == expect_decided
    assert body["ai_used"] is False
    assert "block_html" not in body
    assert spies["metric_incs"] == []
    assert spies["hit_types"] == []
    assert spies["cache_hits"] == []
    assert spies["create"].await_count == 0
    assert spies["begin"].await_count == 0
    assert spies["appeal_calls"] == []
    assert spies["rbi_refresh_calls"] == []
    assert spies["block_html_calls"] == []
    assert ml.await_count == 0


def test_admin_classify_test_write_rate_limit_429(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """POST /admin/classify/test uses with_write_limit like its peers."""
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(rl_mod, "ADMIN_WRITE_LIMIT_PER_MIN", 2)
    _stub_unknown_lists(monkeypatch)
    monkeypatch.setattr(config_mod, "SWG_ML_DISABLED", True)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="global", sub="editor1")

    with TestClient(app_main.app) as client:
        headers = {"Authorization": f"Bearer {tok}"}
        r1 = client.post("/admin/classify/test", json={"url": "https://a.example/"}, headers=headers)
        r2 = client.post("/admin/classify/test", json={"url": "https://b.example/"}, headers=headers)
        r3 = client.post("/admin/classify/test", json={"url": "https://c.example/"}, headers=headers)

    assert r1.status_code == 200, r1.text
    assert r2.status_code == 200, r2.text
    assert r3.status_code == 429
    assert "rate limit" in r3.json()["detail"].lower()


@pytest.mark.asyncio
async def test_dry_run_redis_errors_total_stays_quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    """P4 #1: dry-run must not bump swg_redis_errors_total when Redis raises."""
    from sidecar.app.policy import repository as repository_mod

    redis_err_incs: list[str] = []
    redis_err = _CountingCounter(redis_err_incs, "redis_err")
    monkeypatch.setattr(policy_service_mod, "swg_redis_errors_total", redis_err)
    monkeypatch.setattr(repository_mod, "swg_redis_errors_total", redis_err)

    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(repository_mod, "blocklist_from_batch", AsyncMock(return_value=False))
    monkeypatch.setattr(repository_mod, "whitelist_from_batch", AsyncMock(return_value=False))
    spies = _install_dry_run_side_effect_spies(monkeypatch)

    async def _load_raises(cls, url, *, tenant_id=None, include_whitelist=True, redis_errors=None):
        """Mirror PolicyRedisBatch.load Redis-error handling (repository P4 path)."""
        counter = redis_errors if redis_errors is not None else repository_mod.swg_redis_errors_total
        try:
            raise OSError("redis down")
        except OSError:
            counter.inc()
            return cls(
                threat_blocklisted=False,
                offline_blocklisted=False,
                domain_blocklisted=False,
                domain_whitelisted=False,
                wildcard_parent_hit=False,
                override=None,
            )

    monkeypatch.setattr(repository_mod.PolicyRedisBatch, "load", classmethod(_load_raises))

    async def _boom(*_a, **_k):
        raise OSError("redis down")

    # Cache read in evaluate_cache uses _redis_call — exercises service.py redis_errors path.
    monkeypatch.setattr(classifier, "_redis_call", AsyncMock(side_effect=_boom))

    tasks = BackgroundTasks()
    kwargs = _base_kwargs(url="https://unknown.example/", method="GET")
    kwargs["background_tasks"] = tasks
    await PolicyService.decide(**kwargs, dry_run=True)

    assert redis_err_incs == []
    _assert_dry_run_clean(spies, tasks)


@pytest.mark.asyncio
async def test_dry_run_category_block_has_no_side_effects(monkeypatch: pytest.MonkeyPatch) -> None:
    """W2-PF29 × W3-C1: category dry-run returns lean shape with zero side effects."""
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    monkeypatch.setattr(
        "sidecar.app.categories.service.is_domain_category_blocked",
        AsyncMock(return_value=True),
    )
    spies = _install_dry_run_side_effect_spies(monkeypatch)

    tasks = BackgroundTasks()
    kwargs = _base_kwargs(url="https://cat-blocked.example/")
    kwargs["background_tasks"] = tasks
    decision = await PolicyService.decide(**kwargs, dry_run=True)

    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.hit_type == "category_block"
    assert decision.response.get("verdict") == "block"
    assert decision.response.get("reason") == "category_blocked"
    assert decision.response.get("decided_by") == "category"
    assert decision.response.get("ai_used") is False
    assert "block_html" not in (decision.response or {})
    _assert_dry_run_clean(spies, tasks)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "setup_name,setup",
    [
        ("plane", _setup_case_plane),
        ("ja3", _setup_case_ja3),
        ("suffix", None),
        ("block_list", _setup_case_block_list),
    ],
)
async def test_live_block_json_omits_spurious_ai_used(
    monkeypatch: pytest.MonkeyPatch,
    setup_name: str,
    setup: Callable[[pytest.MonkeyPatch], dict[str, Any]] | None,
) -> None:
    """P4 #2: live plane/JA3/suffix/block_list JSON must not gain lean-only ai_used."""
    if setup_name == "suffix":
        monkeypatch.setattr(config_mod, "BRAND_LOOKALIKE_ENABLED", False)
        monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=False))
        monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=False))
        monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
        monkeypatch.setattr(suffix_table, "lookup_allow_match", lambda _h: None)
        monkeypatch.setattr(suffix_table, "lookup_block", lambda _h: True)
        case = {"url": "https://blocked.suffix.test/", "expect_hit": "suffix_block"}
    else:
        assert setup is not None
        case = setup(monkeypatch)

    tasks = BackgroundTasks()
    kwargs = _base_kwargs(url=case["url"], ja3_hash=case.get("ja3_hash", ""))
    kwargs["background_tasks"] = tasks
    decision = await PolicyService.decide(**kwargs, dry_run=False)

    assert decision.outcome == PolicyOutcome.BLOCK
    assert decision.hit_type == case["expect_hit"]
    resp = decision.response if isinstance(decision.response, dict) else {}
    assert "ai_used" not in resp, setup_name
    # Dry-run of the same path still exposes decided_by + ai_used.
    dry_tasks = BackgroundTasks()
    dry_kwargs = dict(kwargs)
    dry_kwargs["background_tasks"] = dry_tasks
    dry = await PolicyService.decide(**dry_kwargs, dry_run=True)
    dry_resp = dry.response if isinstance(dry.response, dict) else {}
    assert "decided_by" in dry_resp, setup_name
    assert "ai_used" in dry_resp, setup_name


# ---------------------------------------------------------------- hunt P2 console round 3 (R1)
# Email links "Test" and Test a site both POST /admin/classify/test. Pin that the ROUTE (not only
# PolicyService.decide called directly) is a dry run: decide gets dry_run=True and nothing is
# written to Activity, the admin audit chain, the learner (wildcard last-seen), the score cache or
# Redis — except the admin write rate-limit counter. Mutation-checked: with ``dry_run=False`` at
# the route these tests fail.

_REDIS_WRITES = (
    "set", "setex", "getdel", "delete", "expire", "hset", "hincrby", "hdel", "append", "xadd",
    "lpush", "ltrim", "incr", "sadd", "srem", "publish", "eval",
)
_MONGO_WRITES = (
    "insert_one", "insert_many", "update_one", "update_many", "replace_one", "delete_one",
    "delete_many", "bulk_write", "find_one_and_update", "find_one_and_replace",
)


class _RecordingRedis(PolicyRedis):
    """PolicyRedis that records every write command and the key it touched."""

    def __init__(self) -> None:
        super().__init__()
        self.writes: list[tuple[str, str]] = []
        for name in _REDIS_WRITES:
            real = getattr(super(), name)

            async def _rec(*args, _name=name, _real=real, **kwargs):
                key = args[2] if _name == "eval" and len(args) > 2 else (args[0] if args else "")
                self.writes.append((_name, str(key)))
                return await _real(*args, **kwargs)

            setattr(self, name, _rec)

    def pipeline(self, *args, **kwargs):
        return _RecordingPipeline(super().pipeline(*args, **kwargs), self.writes)

    def writes_other_than_rate_limit(self) -> list[tuple[str, str]]:
        # The app lifespan (not the route) renews the background-leader lease concurrently.
        return [
            w
            for w in self.writes
            if not w[1].startswith("admin_write_limit:") and w[1] != config_mod.BACKGROUND_LEADER_LOCK_KEY
        ]


_PIPELINE_READS = frozenset({"exists", "sismember", "hget", "get", "hgetall", "smembers", "execute"})


class _RecordingPipeline:
    """Records every queued pipeline command that is not a known read (unknown counts as a write)."""

    def __init__(self, inner: Any, sink: list[tuple[str, str]]) -> None:
        self._inner = inner
        self._sink = sink

    async def __aenter__(self) -> "_RecordingPipeline":
        return self

    async def __aexit__(self, *_exc) -> None:
        return None

    def __getattr__(self, name: str):
        if name in _PIPELINE_READS:
            return getattr(self._inner, name)

        def _queued(*args, **_kwargs):
            self._sink.append((f"pipeline.{name}", str(args[0]) if args else ""))
            return self

        return _queued


class _RecordingColl:
    """Delegates reads to the real collection; records (and swallows) every write."""

    def __init__(self, inner: Any, sink: list[str], label: str) -> None:
        self._inner = inner
        self._sink = sink
        self._label = label

    def __getattr__(self, name: str):
        if name in _MONGO_WRITES:

            async def _write(*_a, **_k):
                self._sink.append(f"{self._label}.{name}")

            return _write
        return getattr(self._inner, name)


def _install_route_dry_run_spies(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    from sidecar.app import admin_audit_chain
    from sidecar.app import admin_network_host
    from sidecar.app import classifier_io

    spies = _install_dry_run_side_effect_spies(monkeypatch)

    redis = _RecordingRedis()
    monkeypatch.setattr(database_mod, "redis_client", redis)
    spies["redis"] = redis

    mongo_writes: list[str] = []
    for attr in ("mongo_collection", "admin_audit_collection"):
        inner = getattr(database_mod, attr, None)
        monkeypatch.setattr(database_mod, attr, _RecordingColl(inner, mongo_writes, attr), raising=False)
    spies["mongo_writes"] = mongo_writes

    audit = AsyncMock()
    monkeypatch.setattr(admin_audit_chain, "append_admin_audit_entry", audit)
    monkeypatch.setattr(admin_network_host, "append_admin_audit_entry", audit)
    spies["audit"] = audit

    activity_row = AsyncMock()
    learner_seen = AsyncMock()
    monkeypatch.setattr(classifier_io, "log_request", activity_row)
    monkeypatch.setattr(classifier_io, "update_wildcard_last_seen", learner_seen)
    monkeypatch.setattr(classifier, "log_request", activity_row, raising=False)
    monkeypatch.setattr(classifier, "update_wildcard_last_seen", learner_seen, raising=False)
    spies["activity_row"] = activity_row
    spies["learner_seen"] = learner_seen

    decide_calls: list[dict[str, Any]] = []
    real_decide = PolicyService.decide

    async def _decide(*args, **kwargs):
        decide_calls.append(dict(kwargs))
        return await real_decide(*args, **kwargs)

    monkeypatch.setattr(PolicyService, "decide", _decide)
    spies["decide_calls"] = decide_calls
    return spies


@pytest.mark.parametrize(
    ("blocklisted", "whitelisted", "verdict"),
    [(True, False, "block"), (False, True, "allow")],
    ids=["block_list", "allow_list"],
)
def test_admin_classify_test_route_is_a_dry_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path, blocklisted: bool, whitelisted: bool, verdict: str
) -> None:
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(classifier, "is_blocklisted", AsyncMock(return_value=blocklisted))
    monkeypatch.setattr(classifier, "is_whitelisted", AsyncMock(return_value=whitelisted))
    monkeypatch.setattr(classifier, "get_override", AsyncMock(return_value=None))
    set_classifier_facade(classifier)
    tok = _mint_bearer(monkeypatch, tmp_path, roles=["policy_editor"], tenant_id="global", sub="editor1")

    with TestClient(app_main.app) as client:
        spies = _install_route_dry_run_spies(monkeypatch)
        r = client.post(
            "/admin/classify/test",
            json={"url": "https://mail-link.example/login"},
            headers={"Authorization": f"Bearer {tok}"},
        )

    assert r.status_code == 200, r.text
    assert r.json()["verdict"] == verdict

    assert len(spies["decide_calls"]) == 1
    assert spies["decide_calls"][0].get("dry_run") is True

    # Activity row, learner (wildcard last-seen), score cache, metrics/policy-hit records.
    assert spies["log"].await_count == 0
    assert spies["activity_row"].await_count == 0
    assert spies["learner_seen"].await_count == 0
    assert spies["write"].await_count == 0
    assert spies["metric_incs"] == []
    assert spies["hit_types"] == []
    assert spies["cache_hits"] == []
    # No appeal token, RBI launch / availability refresh, or block page HTML.
    assert spies["appeal_calls"] == []
    assert spies["create"].await_count == 0
    assert spies["begin"].await_count == 0
    assert spies["remember"].await_count == 0
    assert spies["rbi_refresh_calls"] == []
    assert spies["block_html_calls"] == []
    # Admin audit chain and every Mongo write.
    assert spies["audit"].await_count == 0
    assert spies["mongo_writes"] == []
    # Redis: only the admin write rate-limit counter (with_write_limit) may change.
    assert spies["redis"].writes_other_than_rate_limit() == []
    assert any(k.startswith("admin_write_limit:") for _n, k in spies["redis"].writes)
