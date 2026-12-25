"""W4-OBS B08: per-gateway policy applied signal from Envoy Wasm gauge vs published version.

States: applied | behind | not_known. A missing/unreadable gauge is never 'applied'.
"""

from __future__ import annotations

import time
from unittest.mock import AsyncMock

import pytest

try:
    from app.edge_policy import applied as applied_mod
except ImportError:  # pragma: no cover
    from sidecar.app.edge_policy import applied as applied_mod


def test_parse_applied_gauge_from_stats_body():
    body = (
        "cluster.sidecar_cluster.upstream_rq_total: 10\n"
        "amastan_policy_applied_version: 42\n"
        "server.live: 1\n"
    )
    assert applied_mod.parse_applied_version_from_stats(body) == 42


def test_parse_applied_gauge_absent_is_none():
    body = "server.live: 1\ncluster.x.upstream_rq_total: 3\n"
    assert applied_mod.parse_applied_version_from_stats(body) is None


def test_compare_applied_equal():
    row = applied_mod.compare_applied(published=10, gauge=10, now=1000.0, behind_since=None)
    assert row["state"] == "applied"
    assert row["published_version"] == 10
    assert row["applied_version"] == 10
    assert row.get("behind_for_seconds") is None


def test_compare_behind_reports_duration():
    row = applied_mod.compare_applied(
        published=12, gauge=10, now=200.0, behind_since=50.0
    )
    assert row["state"] == "behind"
    assert row["behind_for_seconds"] == 150
    assert row["published_version"] == 12
    assert row["applied_version"] == 10


def test_compare_unreadable_is_not_known_never_applied():
    row = applied_mod.compare_applied(published=10, gauge=None, now=1.0, behind_since=None)
    assert row["state"] == "not_known"
    assert row["state"] != "applied"


def test_compare_no_published_is_not_known():
    row = applied_mod.compare_applied(published=None, gauge=10, now=1.0, behind_since=None)
    assert row["state"] == "not_known"


@pytest.mark.asyncio
async def test_collect_gateway_applied_three_states(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub Envoy /stats bodies: a applied, b behind, missing gauge → not_known."""

    async def fake_stats(base: str) -> str | None:
        if "envoy-a" in base:
            return "amastan_policy_applied_version: 7\n"
        if "envoy-b" in base:
            return "amastan_policy_applied_version: 5\n"
        return None

    monkeypatch.setattr(applied_mod, "fetch_envoy_stats_text", fake_stats)
    monkeypatch.setattr(applied_mod, "published_policy_version", lambda: 7)
    monkeypatch.setattr(applied_mod, "_layout_has_ha", lambda: True)
    monkeypatch.setattr(applied_mod, "time", type("T", (), {"time": staticmethod(lambda: 1000.0)})())

    applied_mod._behind_since.clear()
    out = await applied_mod.collect_gateway_applied(
        envoy_a_base="http://envoy-a:9901",
        envoy_b_base="http://envoy-b:9901",
    )
    by_id = {r["id"]: r for r in out["gateways"]}
    assert by_id["envoy_a"]["state"] == "applied"
    assert by_id["envoy_b"]["state"] == "behind"
    assert out["applied_count"] == 1
    assert out["total"] == 2
    assert out["summary_state"] in ("behind", "partial")

    # Missing gauge → not_known (never applied)
    async def only_a(base: str) -> str | None:
        if "envoy-a" in base:
            return "server.live: 1\n"
        return "amastan_policy_applied_version: 7\n"

    monkeypatch.setattr(applied_mod, "fetch_envoy_stats_text", only_a)
    applied_mod._behind_since.clear()
    out2 = await applied_mod.collect_gateway_applied(
        envoy_a_base="http://envoy-a:9901",
        envoy_b_base="http://envoy-b:9901",
    )
    by2 = {r["id"]: r for r in out2["gateways"]}
    assert by2["envoy_a"]["state"] == "not_known"
    assert by2["envoy_a"]["state"] != "applied"


@pytest.mark.asyncio
async def test_unreadable_stats_is_not_known(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(applied_mod, "fetch_envoy_stats_text", AsyncMock(return_value=None))
    monkeypatch.setattr(applied_mod, "published_policy_version", lambda: 3)
    monkeypatch.setattr(applied_mod, "_layout_has_ha", lambda: False)
    out = await applied_mod.collect_gateway_applied(
        envoy_a_base="http://envoy-a:9901",
        envoy_b_base="http://envoy-b:9901",
    )
    assert len(out["gateways"]) == 1
    assert out["gateways"][0]["state"] == "not_known"
    assert out["gateways"][0]["state"] != "applied"


def test_never_set_gauge_zero_is_not_known_never_behind():
    """P2: Wasm gauge default 0 (never set after a successful fetch) is not_known, not behind.

    Published generation can never be 0:
    content_hash.py:66 (``int(...) or 1``); snapshot_builder.py:1993 (``floor + 1``).
    """
    try:
        from app.edge_policy.content_hash import stable_version_from_hash
    except ImportError:  # pragma: no cover
        from sidecar.app.edge_policy.content_hash import stable_version_from_hash

    assert stable_version_from_hash("0" * 64) >= 1
    assert stable_version_from_hash("0" * 64) != 0

    row = applied_mod.compare_applied(published=7, gauge=0, now=100.0, behind_since=None)
    assert row["state"] == "not_known"
    assert row["state"] != "behind"


def test_parse_gauge_zero_from_stats_is_never_set():
    """Stats body with gauge 0 (Envoy default / never record_metric) → treat as unset."""
    body = "amastan_policy_applied_version: 0\nserver.live: 1\n"
    assert applied_mod.parse_applied_version_from_stats(body) is None
