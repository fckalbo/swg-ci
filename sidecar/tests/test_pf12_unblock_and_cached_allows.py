"""W2-PF12 (proof attempt 4, items 25 and 26).

25. R28 alone took 61-63 s to unblock an unlisted host (6 s in the full run; 13.4 s for an allow-listed host).
    R28 adds a block, sees it, and removes it about 3 s later: inside the 2 s debounce and the build of the rebuild
    the add scheduled. That build reads the lists after the removal, finds the content unchanged and keeps the old
    snapshot version (``content_unchanged``). The block the sidecar answered meanwhile is cached by the filter under
    that unchanged version, so it lives its full 60 s TTL. A policy change (the generation W2-C bumps on every list
    or override change) now always publishes a new version, even when the content came back to what it was: a new
    version is a new cache key in the filter, which re-keys within its 5 s refresh.

26. Activity said "reason not recorded" for allows answered from the gateway's cache, even on allow-listed sites:
    the classify answer of an allow carried no ``decided_by`` (the Activity write did), so the filter had nothing to
    keep with the cached allow. Every classify answer now says what decided it.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from sidecar.app import auth as auth_mod
from sidecar.app import classifier as classifier_mod
from sidecar.app import classify_inflight, config
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.auth import Identity
from sidecar.app.edge_policy import snapshot_builder as sb
from sidecar.app.edge_policy.version_rule import publish_new_version
from sidecar.app.policy import repository
from sidecar.tests.test_admin_routes_coverage import PolicyRedis
from sidecar.tests.test_edge_policy_version import env  # noqa: F401  (fixture)
from sidecar.tests.test_logs_api import _patch_lifespan_deps

GEN_KEY = classify_inflight._generation_key("global")


# ---- 25: the rule


def test_the_rule_publishes_a_new_version_for_a_policy_change_even_with_the_same_content() -> None:
    prev = {"ready": True, "content_hash": "h1", "policy_generation": 4}
    assert publish_new_version(prev, "h2", 4), "new content"
    assert publish_new_version(prev, "h1", 5), "same content, a policy change in between (R28 alone)"
    assert not publish_new_version(prev, "h1", 4), "nothing changed: keep the version"
    assert publish_new_version({"ready": False}, "h1", 4), "no snapshot yet"
    # A generation that cannot be read decides nothing: content only, as before.
    assert not publish_new_version(prev, "h1", None)
    # A snapshot built before this change has no recorded generation: one new version, then stable.
    assert publish_new_version({"ready": True, "content_hash": "h1"}, "h1", 4)
    assert not publish_new_version({"ready": True, "content_hash": "h1"}, "h1", None)


# ---- 25: the builder


async def _build() -> dict:
    return await sb.build_edge_policy_snapshot("global")


@pytest.mark.asyncio
async def test_a_block_added_and_removed_before_the_build_still_gets_a_new_version(env) -> None:  # noqa: F811
    redis, policy_dir = env
    redis.kv[GEN_KEY] = "7"
    v0 = (await _build())["version"]
    # R28 alone: add the block (generation 8) and remove it (generation 9) before the rebuild reads the lists.
    redis.kv[GEN_KEY] = "9"
    out = await _build()
    assert not out.get("skipped"), out
    assert out["version"] > v0
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current["policy_generation"] == 9 and current["version"] == out["version"]
    outer = json.loads((policy_dir / "wasm_plugin_config.json").read_text(encoding="utf-8"))
    assert int(json.loads(outer["policy_bundle"])["version"]) == out["version"], "the filter's bundle moves on"
    again = await _build()
    assert (again.get("skipped"), again.get("reason"), again.get("version")) == (True, "content_unchanged", out["version"])


@pytest.mark.asyncio
async def test_without_a_policy_change_an_unchanged_snapshot_keeps_its_version(env) -> None:  # noqa: F811
    redis, _ = env
    redis.kv[GEN_KEY] = "3"
    v0 = (await _build())["version"]
    again = await _build()
    assert (again.get("skipped"), again.get("version")) == (True, v0)


@pytest.mark.asyncio
async def test_the_generation_is_read_before_the_lists(env, monkeypatch) -> None:  # noqa: F811
    """A change during a build must lead to another version: the generation recorded is the one read first."""
    redis, policy_dir = env
    redis.kv[GEN_KEY] = "1"
    await _build()
    real_scan = sb._scan_domain_set

    async def scan_and_change(key, max_domains=None):
        redis.kv[GEN_KEY] = "2"            # an admin change lands while the build reads the lists
        return await real_scan(key, max_domains=max_domains)

    monkeypatch.setattr(sb, "_scan_domain_set", scan_and_change)
    redis.sets["block"].add("new.test")
    await _build()
    current = json.loads((policy_dir / "current.json").read_text(encoding="utf-8"))
    assert current["policy_generation"] == 1, "recorded as read before the lists, so the next build publishes again"


# ---- 26: every classify answer says what decided it


@pytest.fixture
def classify_env(monkeypatch, jwt_key_paths):
    _patch_lifespan_deps(monkeypatch)
    monkeypatch.setattr(database_mod, "redis_client", PolicyRedis())
    monkeypatch.setattr(classifier_mod, "is_blocklisted", AsyncMock(return_value=False))
    monkeypatch.setattr(classifier_mod, "log_and_update_wildcard", AsyncMock())
    monkeypatch.setattr(config, "SWG_ML_DISABLED", True)
    classify_inflight._inflight.clear()

    async def _identity(request: Request):
        return Identity(tenant_id="t-acme", user_id="u1", claims={}, roles=[])

    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _identity
    yield
    app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
    classify_inflight._inflight.clear()


def _classify(url: str) -> dict:
    with TestClient(app_main.app) as client:
        r = client.post("/classify", json={"url": url, "method": "GET", "jwt_token": "x"})
    assert r.status_code == 200, r.text
    return r.json()


def test_an_allow_listed_answer_says_allow_list(classify_env, monkeypatch) -> None:
    monkeypatch.setattr(repository, "whitelist_from_batch", AsyncMock(return_value=True))
    body = _classify("http://www.example.edu/")
    assert (body["verdict"], body.get("decided_by")) == ("allow", "allow_list"), body


def test_an_unknown_site_on_an_edition_without_ai_says_default_allow(classify_env, monkeypatch) -> None:
    monkeypatch.setattr(repository, "whitelist_from_batch", AsyncMock(return_value=False))
    monkeypatch.setattr(config, "SWG_NO_AI_UNKNOWN_ACTION", "allow")
    body = _classify("http://info.cern.ch/qa")
    assert (body["verdict"], body.get("decided_by")) == ("allow", "default_allow"), body
