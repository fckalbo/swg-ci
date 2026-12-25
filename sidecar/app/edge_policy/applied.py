"""Per-gateway policy applied signal (W4-OBS B08).

Reads the Wasm gauge ``amastan_policy_applied_version`` from each Envoy admin
``/stats`` (GET only — never an admin write) and compares it with the published
snapshot version on disk. States: ``applied``, ``behind``, ``not_known``.
A signal that cannot be read is ``not_known``, never ``applied``.

W11-S05: each row also says whether that gateway's filter keeps scoped hosts away from its own answers
(``swg_wasm_scoped_supported``), which scoped-set revision it applied (``swg_wasm_scoped_rev``) and whether it
is failing closed on an unreadable scoped set (``swg_wasm_scoped_unreadable``, reason code). A gateway whose
stats cannot be read, or an older filter without the stat, is ``scoped_supported: False``.

W11 s05b: ``bundle_trimmed_allows`` is how many allow entries the builder left out of the bundle version that gateway
applied (its versioned manifest); None when the applied version or its manifest is not known. Round 2:
``fail_open`` is the fail mode published with that version (the filter reads it from its plugin configuration);
None when it was not recorded, never a default.
"""

from __future__ import annotations

import logging
import os
import re
import time
from typing import Any

import httpx

from .snapshot_builder import read_bundle_fail_open, read_bundle_trimmed_allows, read_snapshot_status

logger = logging.getLogger(__name__)

GAUGE_NAME = "amastan_policy_applied_version"
_GAUGE_RE = re.compile(
    rf"(?:^|\n)(?:[^\n]*\.)?{re.escape(GAUGE_NAME)}\s*:\s*(\d+)\s*(?:\n|$)"
)

SCOPED_SUPPORTED_GAUGE = "swg_wasm_scoped_supported"
SCOPED_REV_GAUGE = "swg_wasm_scoped_rev"
SCOPED_UNREADABLE_GAUGE = "swg_wasm_scoped_unreadable"
BUNDLE_OVER_LIMIT_GAUGE = "swg_wasm_bundle_over_limit"

# gateway id → monotonic time when we first observed behind
_behind_since: dict[str, float] = {}


def parse_gauge_from_stats(body: str | None, name: str) -> int | None:
    """One gauge value from an Envoy ``/stats`` text body (any stat prefix); None when absent or unreadable."""
    if not body:
        return None
    m = re.search(rf"(?:^|\n)(?:[^\n]*\.)?{re.escape(name)}\s*:\s*(\d+)\s*(?:\n|$)", body)
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def parse_scoped_capability_from_stats(body: str | None) -> dict[str, Any]:
    """W11-S05 per-gateway fields: ``scoped_supported`` (only a gauge of 1), ``scoped_rev``, ``scoped_unreadable``."""
    return {
        "scoped_supported": parse_gauge_from_stats(body, SCOPED_SUPPORTED_GAUGE) == 1,
        "scoped_rev": parse_gauge_from_stats(body, SCOPED_REV_GAUGE),
        "scoped_unreadable": parse_gauge_from_stats(body, SCOPED_UNREADABLE_GAUGE),
    }


def parse_bundle_limit_from_stats(body: str | None) -> dict[str, Any]:
    """W11-S05 round 2 (F5): ``bundle_over_limit``. True: the gateway's last bundle answer was over its fetch limit
    and was not read (it keeps an older bundle); False: within the limit; None: not known (no stats, or a filter
    without the gauge)."""
    value = parse_gauge_from_stats(body, BUNDLE_OVER_LIMIT_GAUGE)
    return {"bundle_over_limit": None if value is None else value >= 1}


def parse_applied_version_from_stats(body: str) -> int | None:
    """Extract the applied-version gauge from an Envoy ``/stats`` text body.

    Gauge ``0`` means never set after a successful fetch (Wasm default). A real
    published generation is never 0 (``content_hash.py:52`` ``or 1``;
    ``snapshot_builder.py:1571`` ``floor + 1``), so treat 0 as absent.
    """
    if not body:
        return None
    m = _GAUGE_RE.search(body)
    if not m:
        return None
    try:
        value = int(m.group(1))
    except ValueError:
        return None
    if value == 0:
        return None
    return value


def published_policy_version() -> int | None:
    """Published snapshot version from ``current.json``, or None when unreadable."""
    status = read_snapshot_status()
    if not status.get("ready"):
        return None
    raw = status.get("version")
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def compare_applied(
    *,
    published: int | None,
    gauge: int | None,
    now: float,
    behind_since: float | None,
    gateway_id: str | None = None,
) -> dict[str, Any]:
    """Compare published vs gauge. Unreadable → ``not_known`` (never ``applied``).

    Gauge ``0`` is the Wasm never-set default (configure path does not record the
    metric). Published versions are never 0 (``content_hash.py:52``,
    ``snapshot_builder.py:1571``), so ``0`` is ``not_known``, never ``behind``.
    """
    row: dict[str, Any] = {
        "published_version": published,
        "applied_version": gauge,
        "behind_for_seconds": None,
        "behind_since": None,
    }
    if published is None or gauge is None or gauge == 0:
        row["state"] = "not_known"
        return row
    if gauge == published:
        row["state"] = "applied"
        return row
    if gauge < published:
        started = behind_since if behind_since is not None else now
        row["state"] = "behind"
        row["behind_since"] = started
        row["behind_for_seconds"] = max(0, int(now - started))
        return row
    # Gauge ahead of published (HA lag / race): not a known applied match.
    row["state"] = "not_known"
    return row


def _layout_has_ha() -> bool:
    """True when envoy-b is expected (same rule as metrics_api._layout_has_ha_replicas)."""
    return (os.getenv("SWG_LAYOUT") or "ha").strip().lower() not in ("standard", "lite")


async def fetch_envoy_stats_text(base: str, *, timeout: float = 2.0) -> str | None:
    """GET ``{base}/stats`` (read-only). None when unreadable."""
    url = f"{base.rstrip('/')}/stats"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout)) as client:
            resp = await client.get(url)
        if resp.status_code >= 400:
            return None
        return resp.text or ""
    except Exception:
        logger.warning("Envoy stats read failed for %s", base, exc_info=True)
        return None


async def collect_gateway_applied(
    *,
    envoy_a_base: str | None = None,
    envoy_b_base: str | None = None,
) -> dict[str, Any]:
    """Per-gateway applied rows for system-health and the top-bar GET."""
    ea = (envoy_a_base or os.getenv("DASHBOARD_ENVOY_A_ADMIN", "http://envoy-a:9901")).rstrip("/")
    eb = (envoy_b_base or os.getenv("DASHBOARD_ENVOY_B_ADMIN", "http://envoy-b:9901")).rstrip("/")
    published = published_policy_version()
    now = time.time()
    gateways: list[dict[str, Any]] = []

    specs = [("envoy_a", ea)]
    if _layout_has_ha():
        specs.append(("envoy_b", eb))

    for gid, base in specs:
        stats = await fetch_envoy_stats_text(base)
        gauge = parse_applied_version_from_stats(stats) if stats is not None else None
        prev_behind = _behind_since.get(gid)
        row = compare_applied(
            published=published,
            gauge=gauge,
            now=now,
            behind_since=prev_behind,
            gateway_id=gid,
        )
        row["id"] = gid
        row.update(parse_scoped_capability_from_stats(stats))
        row.update(parse_bundle_limit_from_stats(stats))
        row["bundle_trimmed_allows"] = read_bundle_trimmed_allows(gauge)
        row["fail_open"] = read_bundle_fail_open(gauge)
        if row["state"] == "behind":
            if gid not in _behind_since:
                _behind_since[gid] = float(row["behind_since"] or now)
            row["behind_since"] = _behind_since[gid]
            row["behind_for_seconds"] = max(0, int(now - _behind_since[gid]))
        else:
            _behind_since.pop(gid, None)
        gateways.append(row)

    applied_count = sum(1 for g in gateways if g["state"] == "applied")
    total = len(gateways)
    if total == 0:
        summary = "not_known"
    elif applied_count == total:
        summary = "applied"
    elif any(g["state"] == "behind" for g in gateways):
        summary = "behind"
    elif any(g["state"] == "not_known" for g in gateways):
        summary = "not_known"
    else:
        summary = "not_known"

    return {
        "gateways": gateways,
        "applied_count": applied_count,
        "total": total,
        "published_version": published,
        "summary_state": summary,
    }
