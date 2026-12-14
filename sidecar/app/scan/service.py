"""Shared ClamAV scan payload logic for POST /scan/file and admin scan APIs."""

from __future__ import annotations

import hashlib
import time
from typing import Any

from .. import config
from . import cache, clamd, runtime
from .metrics import bump_fail_open, record_scan


def skipped_body(
    *,
    sha256: str | None,
    reason: str,
    fail_open: bool,
    duration_ms: float,
    mode: str | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "sha256": sha256,
        "verdict": "skipped",
        "signature": None,
        "cached": False,
        "fail_open": fail_open,
        "engine": "clamav",
        "reason": reason,
        "scan_duration_ms": round(duration_ms, 3),
    }
    if mode is not None:
        body["mode"] = mode
    return body


async def scan_payload(
    payload: bytes,
    *,
    filename: str | None = None,
    trace_id: str | None = None,
) -> dict[str, Any]:
    """Scan raw bytes. Never claim clean when unscanned."""
    started = time.perf_counter()
    rt = await runtime.effective()  # cached; admin can switch scanning / mode without a redeploy
    scan_mode = rt["mode"]

    if not rt["enabled"]:
        duration_ms = (time.perf_counter() - started) * 1000.0
        body = skipped_body(
            sha256=None,
            reason="file_scan_disabled",
            fail_open=True,
            duration_ms=duration_ms,
            mode=scan_mode,
        )
        record_scan(verdict="skipped", cached=False, fail_open=True, duration_s=duration_ms / 1000.0)
        bump_fail_open("file_scan_disabled")
        return body

    max_bytes = int(config.MAX_SCAN_SIZE_MB) * 1024 * 1024
    if len(payload) > max_bytes:
        duration_ms = (time.perf_counter() - started) * 1000.0
        body = skipped_body(
            sha256=None,
            reason="oversize",
            fail_open=True,
            duration_ms=duration_ms,
            mode=scan_mode,
        )
        record_scan(verdict="skipped", cached=False, fail_open=True, duration_s=duration_ms / 1000.0)
        bump_fail_open("oversize")
        return body

    sha256 = hashlib.sha256(payload).hexdigest()

    cached = await cache.get_cached_verdict(sha256)
    if cached is not None:
        duration_ms = (time.perf_counter() - started) * 1000.0
        out = dict(cached)
        out["cached"] = True
        out["scan_duration_ms"] = round(duration_ms, 3)
        if filename:
            out.setdefault("filename", filename)
        if trace_id:
            out.setdefault("trace_id", trace_id)
        record_scan(
            verdict=str(out.get("verdict") or "skipped"),
            cached=True,
            fail_open=bool(out.get("fail_open")),
            duration_s=duration_ms / 1000.0,
        )
        return out

    owned = await cache.try_begin_inflight(sha256)
    if not owned:
        waited = await cache.wait_for_cached(sha256)
        duration_ms = (time.perf_counter() - started) * 1000.0
        if waited is not None:
            out = dict(waited)
            out["cached"] = True
            out["scan_duration_ms"] = round(duration_ms, 3)
            record_scan(
                verdict=str(out.get("verdict") or "skipped"),
                cached=True,
                fail_open=bool(out.get("fail_open")),
                duration_s=duration_ms / 1000.0,
            )
            return out

    try:
        result = await clamd.scan_bytes(payload)
        duration_ms = (time.perf_counter() - started) * 1000.0

        if result.unavailable:
            body = skipped_body(
                sha256=sha256,
                reason="clamav_unavailable",
                fail_open=True,
                duration_ms=duration_ms,
                mode=scan_mode,
            )
            if scan_mode == "block":
                body["fail_open"] = False
            await cache.set_cached_verdict(sha256, {**body, "cached": False})
            record_scan(
                verdict="skipped",
                cached=False,
                fail_open=bool(body["fail_open"]),
                duration_s=duration_ms / 1000.0,
            )
            bump_fail_open("clamav_unavailable")
            return body

        verdict = "infected" if result.infected else "clean"
        body = {
            "sha256": sha256,
            "verdict": verdict,
            "signature": result.signature,
            "cached": False,
            "fail_open": False,
            "engine": "clamav",
            "reason": None,
            "scan_duration_ms": round(duration_ms, 3),
        }
        if filename:
            body["filename"] = filename
        if trace_id:
            body["trace_id"] = trace_id
        await cache.set_cached_verdict(sha256, body)
        record_scan(verdict=verdict, cached=False, fail_open=False, duration_s=duration_ms / 1000.0)
        if verdict == "infected" and config.FF_CORRELATOR_ENABLED:
            try:
                from ..correlation import events as corr_events

                tid = await corr_events.emit_event(
                    kind="scan.infected",
                    trace_id=trace_id,
                    sha256=sha256,
                    signature=result.signature,
                    verdict="infected",
                    summary=f"malware {result.signature or 'unknown'}",
                    site=getattr(config, "CASE_ASSEMBLY_SITE_ID", None),
                    source_type="live",
                    extra={"filename": filename} if filename else None,
                )
                if tid and not trace_id:
                    body["trace_id"] = tid
            except Exception:
                pass
        return body
    finally:
        await cache.end_inflight(sha256)


async def get_status() -> dict[str, Any]:
    """Honesty status for Admin Security → Antivirus (does not affect /ready)."""
    up = await clamd.ping_clamav()
    rt = await runtime.effective()
    return {
        "clamav_up": bool(up),
        "ff_file_scan_enabled": rt["enabled"],
        "scan_fail_mode": rt["mode"],
        "settings_source": rt["source"],
        "max_scan_size_mb": int(config.MAX_SCAN_SIZE_MB),
        "engine": "clamav",
        "detect_only": rt["mode"] == "detect_only",
        "assembly": "v1-pr15",
        "pr15": {
            "direction": "response_body_only",
            "upload_path": "hold",
            "facade": "envoy_lua_or_ext_proc → sidecar /scan/file → clamd",
            "honesty": (
                "Download file scan via Envoy response interceptor → sidecar → ClamAV. "
                "Not a laptop AV substitute. HTML/JS/CSS never scanned. "
                "Upload/request-body scan HOLD. Community default detect_only / fail-open."
            ),
            "rss_gates": {
                "clamav_soft_mib": 1200,
                "clamav_hard_mib": 1536,
                # Whole ML sidecar container (Lua→/scan/file). Dedicated ext_proc
                # worker 512/768 from merge 77 applies only if a separate process exists.
                "sidecar_container_soft_mib": 2048,
                "sidecar_container_hard_mib": 4096,
            },
        },
    }
