"""Reusable Ops brief section generators — compose into ops_brief; P1 filters reuse these."""

from __future__ import annotations

from typing import Any, Awaitable, Callable

from . import coverage, dlp, fleet, traffic

SectionFn = Callable[..., Awaitable[dict[str, Any]]]

SECTION_REGISTRY: dict[str, SectionFn] = {
    "coverage_and_data_window": coverage.build,
    "traffic_verdicts": traffic.build_verdicts,
    "top_blocked_rbi": traffic.build_top_blocked,
    "dlp_detections": dlp.build,
    "fleet_readiness": fleet.build,
}

# v1.0 ops_brief order (Access section deferred until C0 honest — 106 merge)
OPS_BRIEF_SECTIONS_V1 = [
    "coverage_and_data_window",
    "traffic_verdicts",
    "top_blocked_rbi",
    "dlp_detections",
    "fleet_readiness",
]


async def run_sections(
    section_ids: list[str],
    *,
    tenant_id: str,
    from_ts: float,
    to_ts: float,
    retention_days: int,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for sid in section_ids:
        fn = SECTION_REGISTRY.get(sid)
        if not fn:
            out.append(
                {
                    "section_id": sid,
                    "title": sid,
                    "status": "error",
                    "reason": "unknown_section",
                    "headers": ["metric", "value"],
                    "rows": [],
                }
            )
            continue
        try:
            block = await fn(
                tenant_id=tenant_id,
                from_ts=from_ts,
                to_ts=to_ts,
                retention_days=retention_days,
            )
            block.setdefault("section_id", sid)
            out.append(block)
        except Exception as exc:  # noqa: BLE001 — soft-fail per section
            out.append(
                {
                    "section_id": sid,
                    "title": sid,
                    "status": "error",
                    "reason": str(exc)[:160],
                    "headers": ["metric", "value"],
                    "rows": [["error", str(exc)[:160]]],
                }
            )
    return out
