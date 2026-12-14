"""The two reads of Envoy's admin API the AI guard doctor needs: the guard cluster's hosts and the fail-open /
fail-closed counters. Only ``/clusters?format=json`` and ``/stats?format=json``; never ``/config_dump``."""

from __future__ import annotations

import logging
import os
import re

import httpx

logger = logging.getLogger(__name__)

CLUSTER = "ai_guard_cluster"
TIMEOUT_S = 1.0
_transport: httpx.AsyncBaseTransport | None = None  # tests only: a fake admin
# Plan 1 renders one ext_proc filter per mode with stat_prefix ai_guard_open / ai_guard_closed:
# http.<hcm>.ext_proc.ai_guard_open.failure_mode_allowed and ...ai_guard_closed.streams_failed.
_OPEN = re.compile(r"(?:^|\.)ext_proc\.ai_guard_open\.failure_mode_allowed$")
_CLOSED = re.compile(r"(?:^|\.)ext_proc\.ai_guard_closed\.streams_failed$")


def _base() -> str:
    # Read on every call: the admin address can change with the deployment.
    return os.getenv("DASHBOARD_ENVOY_A_ADMIN", "http://envoy-a:9901").rstrip("/")


async def _get_json(path: str) -> dict | None:
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(TIMEOUT_S), transport=_transport) as client:
            resp = await client.get(f"{_base()}{path}")
        if resp.status_code != 200:
            return None
        data = resp.json()
        return data if isinstance(data, dict) else None
    except Exception as exc:  # noqa: BLE001 - class only
        logger.warning("envoy admin %s failed (%s)", path.split("?")[0], type(exc).__name__)
        return None


def _host_healthy(host: dict) -> bool:
    hs = host.get("health_status")
    if not isinstance(hs, dict):
        return False
    if hs.get("failed_active_health_check") or hs.get("failed_outlier_check") or hs.get("failed_active_degraded_check"):
        return False
    return hs.get("eds_health_status") in (None, "HEALTHY")


async def guard_cluster_hosts() -> tuple[int, int] | None:
    """(healthy, total) hosts of the AI guard cluster; (0, 0) when Envoy does not have the cluster; None on error."""
    data = await _get_json("/clusters?format=json")
    if data is None or not isinstance(data.get("cluster_statuses"), list):
        return None
    for c in data["cluster_statuses"]:
        if isinstance(c, dict) and c.get("name") == CLUSTER:
            hosts = [h for h in (c.get("host_statuses") or []) if isinstance(h, dict)]
            return sum(1 for h in hosts if _host_healthy(h)), len(hosts)
    return 0, 0


async def guard_gap_counters() -> dict[str, int] | None:
    """{"passed_unchecked": Σ ai_guard_open failure_mode_allowed, "refused": Σ ai_guard_closed streams_failed}
    since Envoy started; None on error."""
    data = await _get_json("/stats?format=json")
    if data is None or not isinstance(data.get("stats"), list):
        return None
    passed = refused = 0
    for s in data["stats"]:
        if not isinstance(s, dict) or type(s.get("value")) is not int:
            continue
        name = str(s.get("name", ""))
        if _OPEN.search(name):
            passed += s["value"]
        elif _CLOSED.search(name):
            refused += s["value"]
    return {"passed_unchecked": passed, "refused": refused}
