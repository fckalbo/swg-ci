"""Loki-backed logs BFF: parameterized queries only (no raw LogQL from clients)."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from . import classifier, config, database
from .admin_audit_chain import guarded_admin_change
from .auth import Identity
from .error_codes.enrich import enrich_log_rows
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/logs", tags=["logs"])

_LOG_STORE_NOT_IN_EDITION = (
    "The log store is not part of this edition. Use the support bundle."
)


def _obs_full_probe() -> tuple[str, str | None]:
    """Return ``("on"|"off"|"unknown", detail)``.

    ``not_in_edition`` is only valid on a clean ``off``. A lookup failure must fail
    the check (unknown), never soft-pass as absent.
    """
    try:
        from .modules import module_enabled

        return ("on" if bool(module_enabled("obs_full")) else "off", None)
    except Exception as exc:
        logger.warning("module_enabled(obs_full) failed during logs probe", exc_info=True)
        return ("unknown", str(exc) or "module resolution failed")


def _raise_obs_full_unknown(detail: str | None) -> None:
    raise HTTPException(
        status_code=503,
        detail={
            "code": "module_resolution_failed",
            "message": detail or "Could not resolve edition modules",
            "honesty": "Edition / module list could not be read — not marked absent.",
        },
    )


def _obs_full_on() -> bool:
    """True when obs_full is on. Raises 503 when the module set cannot be resolved."""
    state, detail = _obs_full_probe()
    if state == "unknown":
        _raise_obs_full_unknown(detail)
    return state == "on"


def _require_log_store() -> None:
    state, detail = _obs_full_probe()
    if state == "unknown":
        _raise_obs_full_unknown(detail)
    if state == "off":
        raise HTTPException(
            status_code=404,
            detail={
                "code": "not_in_edition",
                "message": _LOG_STORE_NOT_IN_EDITION,
                "honesty": _LOG_STORE_NOT_IN_EDITION,
            },
        )


def _blocked_noise_service_name(name: str) -> bool:
    """Strip lab noise / mis-merged names that are never real AI-SWG infra containers."""
    n = (name or "").strip().lower()
    return not n or n.startswith("adminlegacy.") or n.startswith("adminrbi.")


def _sort_log_service_names(names: Iterable[str]) -> list[str]:
    """Stable order for the service picker: allowlist members first, then swg-/milvus-, then rest."""
    allow = config.LOG_SERVICE_ALLOWLIST
    uniq = {n for n in names if isinstance(n, str) and n.strip() and not _blocked_noise_service_name(n)}

    def key(n: str) -> tuple[int, int, str]:
        """Sort key: allowlisted and core infra names before others, then case-insensitive name."""
        in_allow = n in allow and not _blocked_noise_service_name(n)
        core = n.startswith("swg-") or n.startswith("milvus-") or n.startswith("rbi_")
        return (0 if in_allow else 1, 0 if core else 1, n.lower())

    return sorted(uniq, key=key)


# ---------- HTTP routes ----------
@router.get("/services")
async def logs_allowed_services(_principal: Identity = Depends(require_role("soc_reader"))):
    """Container names for the Logs UI.

    Uses ``LOG_SERVICE_ALLOWLIST`` only — **no** Loki ``/label/container/values`` discovery merge.
    Entries matching ``adminlegacy.*`` are dropped even if accidentally present in env.
    """
    if not _obs_full_on():
        return {
            "services": [],
            "obs_full": False,
            "honesty": _LOG_STORE_NOT_IN_EDITION,
        }
    if await _log_store_off_by_choice():
        return {"services": [], "obs_full": False, **_off_by_choice_fields()}
    filtered = (n for n in config.LOG_SERVICE_ALLOWLIST if not _blocked_noise_service_name(n))
    return {"services": _sort_log_service_names(filtered), "obs_full": True}


async def _log_store_off_by_choice() -> bool:
    """W9-6 F2: Loki was stopped by "Use my monitoring" (the strict off_by_choice rule: switch on and
    a confirmed absence; not the Health row's rule; never raises)."""
    from .own_monitoring import off_by_choice

    return await off_by_choice("loki")


def _off_by_choice_fields() -> dict[str, str]:
    from .own_monitoring import OFF_LOG_STORE

    return {"detail": "off_by_choice", "reason": "own_monitoring", "honesty": OFF_LOG_STORE}


async def _require_log_store_on() -> None:
    """``_require_log_store``, then W9-6 F2: 404 ``off_by_choice`` (no Loki call, never 502/503 "down")
    once the switch stopped Loki."""
    _require_log_store()
    await _refuse_if_off_by_choice()


async def _refuse_if_off_by_choice() -> None:
    if await _log_store_off_by_choice():
        honesty = _off_by_choice_fields()["honesty"]
        raise HTTPException(
            status_code=404,
            detail={"code": "off_by_choice", "reason": "own_monitoring", "message": honesty, "honesty": honesty},
        )


_SERVICE_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")
_EXPORT_MAX = 2000
_QUERY_LIMIT_MAX = 1000


def _principal_tenant(principal: Identity) -> str:
    """Normalize the JWT tenant id (defaults to ``global``)."""
    return (principal.tenant_id or "global").strip() or "global"


# ---------- LogQL / Loki query helpers ----------
def _validate_service_name_syntax(service: str) -> str:
    """Reject container names outside the safe character set."""
    s = (service or "").strip()
    if not s or not _SERVICE_RE.match(s):
        raise HTTPException(status_code=400, detail="Invalid service name")
    return s


async def _ensure_service_allowed(service: str) -> str:
    """Validate syntax and ensure the service is in ``LOG_SERVICE_ALLOWLIST``."""
    s = _validate_service_name_syntax(service)
    if _blocked_noise_service_name(s) or s not in config.LOG_SERVICE_ALLOWLIST:
        raise HTTPException(status_code=400, detail="Service is not in the allowlist")
    return s


def _parse_iso8601(value: str, *, field: str) -> datetime:
    """Parse an ISO-8601 timestamp string to UTC ``datetime``."""
    raw = (value or "").strip()
    if not raw:
        raise HTTPException(status_code=400, detail=f"Missing {field}")
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid {field}") from exc


def _to_ns_epoch(dt: datetime) -> str:
    """Convert a ``datetime`` to Loki nanosecond epoch string."""
    return str(int(dt.timestamp() * 1_000_000_000))


def _ns_to_iso(ns_str: str) -> str:
    """Convert a Loki nanosecond timestamp string to ISO-8601 UTC."""
    ns = int(ns_str)
    sec, rem_ns = divmod(ns, 1_000_000_000)
    dt = datetime.fromtimestamp(sec, tz=timezone.utc) + timedelta(microseconds=rem_ns // 1_000)
    return dt.isoformat().replace("+00:00", "Z")


def _iso_to_ns(iso: str) -> int:
    """Convert an ISO-8601 string to nanoseconds since epoch."""
    raw = (iso or "").strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return int(dt.timestamp() * 1_000_000_000)


def _encode_log_cursor(start_ns: str, end_ns: str) -> str:
    """URL-safe base64 cursor bundling Loki query window bounds."""
    payload = json.dumps({"s": start_ns, "e": end_ns}, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_log_cursor(cur: str) -> tuple[str, str]:
    """Decode a pagination cursor to ``(start_ns, end_ns)``."""
    try:
        s = cur.strip()
        pad = "=" * ((4 - len(s) % 4) % 4)
        raw = base64.urlsafe_b64decode(s + pad)
        j = json.loads(raw.decode("utf-8"))
        s, e = str(j["s"]), str(j["e"])
        if not s.isdigit() or not e.isdigit():
            raise ValueError("cursor bounds must be numeric")
        return s, e
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid cursor") from exc


# Fixed pattern (never user input) for the Logs page default view "errors in the last hour".
_ERRORS_ONLY_FILTER = ' |~ "(?i)(error|exception|traceback|critical|fatal)"'


def _build_logql(service: str, search: str | None, *, errors_only: bool = False) -> str:
    """Build a safe LogQL selector for one container plus optional line filter."""
    base = f'{{container="{service}"}}'
    if errors_only:
        base += _ERRORS_ONLY_FILTER
    if not (search or "").strip():
        return base
    frag = (search or "").strip()[:500]
    escaped = frag.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    return f'{base} |= "{escaped}"'


def _loki_upstream_unavailable(exc: httpx.RequestError | None, *, http_status: int | None = None) -> HTTPException:
    """Raise 503 when Loki cannot be reached (connection/DNS/timeout)."""
    hint = (
        "Check that the Loki service is running (docker compose: `loki`), healthy, and that "
        f"LOKI_URL ({config.LOKI_URL}) is reachable from the sidecar."
    )
    if exc is not None:
        logger.warning("Loki request failed: %s", exc)
        return HTTPException(
            status_code=503,
            detail=f"Logs backend unreachable ({type(exc).__name__}: {exc}). {hint}",
        )
    return HTTPException(
        status_code=503,
        detail=f"Loki returned HTTP {http_status}. {hint}",
    )


async def _loki_get_json(path: str, params: dict[str, Any]) -> dict[str, Any]:
    """GET a Loki API path and return parsed JSON (503 on upstream failure)."""
    client = classifier.http_client
    if client is None:
        raise HTTPException(status_code=503, detail="Loki client not initialized")
    url = f"{config.LOKI_URL}{path}"
    try:
        resp = await client.get(url, params=params)
    except httpx.RequestError as exc:
        raise _loki_upstream_unavailable(exc) from exc
    if resp.status_code >= 400:
        logger.warning("Loki error %s: %s", resp.status_code, resp.text[:500])
        raise _loki_upstream_unavailable(None, http_status=resp.status_code)
    return resp.json()


def _streams_to_lines(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten Loki ``query_range`` stream values into normalized log line dicts."""
    out: list[dict[str, Any]] = []
    if data.get("status") != "success":
        return out
    result = (data.get("data") or {}).get("result") or []
    for stream in result:
        labels = stream.get("stream") or {}
        container = str(labels.get("container") or labels.get("container_name") or "")
        for ts_ns, line in stream.get("values") or []:
            ts_key = str(ts_ns)
            out.append(
                {
                    "ts": _ns_to_iso(ts_key),
                    "ts_ns": ts_key,
                    "line": line,
                    "container": container,
                }
            )
    return out


class LogAcknowledgeBody(BaseModel):
    """Request body for marking a log time range as reviewed."""

    service: str = Field(..., min_length=1, max_length=256)
    start_time: str = Field(..., min_length=1)
    end_time: str = Field(..., min_length=1)
    filters: dict[str, Any] | None = None
    note: str | None = Field(None, max_length=2000)


class LogDeleteBody(BaseModel):
    """Request body for submitting a Loki log deletion (superadmin)."""

    service: str = Field(..., min_length=1, max_length=256)
    start_time: str = Field(..., min_length=1)
    end_time: str = Field(..., min_length=1)


def _query_fingerprint(service: str, start: datetime, end: datetime, filters: dict | None) -> str:
    """Stable SHA-256 hex digest identifying a log query window + filters."""
    payload = {
        "service": service,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "filters": filters or {},
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def _normalize_direction(direction: str) -> str:
    """Validate Loki sort direction (``forward`` or ``backward``)."""
    d = (direction or "backward").strip().lower()
    if d not in ("forward", "backward"):
        raise HTTPException(status_code=400, detail="direction must be forward or backward")
    return d


@router.get("/query")
async def logs_query(
    service: str = Query(..., min_length=1),
    search: str | None = Query(None, max_length=500),
    minutes: int = Query(15, ge=1, le=24 * 60),
    limit: int = Query(200, ge=1, le=_QUERY_LIMIT_MAX),
    direction: str = Query("backward"),
    cursor: str | None = Query(None, max_length=4096),
    errors_only: bool = Query(False),
    principal: Identity = Depends(require_role("soc_reader")),
):
    """Query Loki for log lines with optional search, time window, and cursor pagination."""
    await _require_log_store_on()
    svc = await _ensure_service_allowed(service)
    d = _normalize_direction(direction)
    if cursor and d != "backward":
        raise HTTPException(
            status_code=400,
            detail="cursor pagination is only supported with direction=backward (newest first)",
        )
    logql = _build_logql(svc, search, errors_only=errors_only)
    if cursor:
        start_ns, end_ns = _decode_log_cursor(cursor)
    else:
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=minutes)
        start_ns = _to_ns_epoch(start)
        end_ns = _to_ns_epoch(end)
    fetch_limit = min(limit + 1, _QUERY_LIMIT_MAX + 1)
    params = {
        "query": logql,
        "limit": str(fetch_limit),
        "start": start_ns,
        "end": end_ns,
        "direction": d,
    }
    payload = await _loki_get_json("/loki/api/v1/query_range", params)
    lines = _streams_to_lines(payload)
    lines.sort(key=lambda x: x["ts"], reverse=(d == "backward"))
    has_more = len(lines) > limit
    page_lines = enrich_log_rows(lines[:limit])
    next_cursor = None
    if has_more and page_lines:
        oldest_raw = page_lines[-1].get("ts_ns") or str(_iso_to_ns(page_lines[-1]["ts"]))
        oldest_ns = int(oldest_raw)
        next_cursor = _encode_log_cursor(start_ns, str(max(0, oldest_ns - 1)))
    return {
        "lines": page_lines,
        "total": len(page_lines),
        "has_more": has_more,
        "next_cursor": next_cursor,
    }


@router.get("/export")
async def logs_export(
    service: str = Query(..., min_length=1),
    search: str | None = Query(None, max_length=500),
    minutes: int = Query(15, ge=1, le=24 * 60),
    direction: str = Query("backward"),
    principal: Identity = Depends(require_role("soc_reader")),
):
    """Export up to ``_EXPORT_MAX`` log lines as CSV attachment."""
    await _require_log_store_on()
    svc = await _ensure_service_allowed(service)
    d = _normalize_direction(direction)
    logql = _build_logql(svc, search)
    end = datetime.now(timezone.utc)
    start = end - timedelta(minutes=minutes)
    params = {
        "query": logql,
        "limit": str(_EXPORT_MAX + 1),
        "start": _to_ns_epoch(start),
        "end": _to_ns_epoch(end),
        "direction": d,
    }
    payload = await _loki_get_json("/loki/api/v1/query_range", params)
    lines = _streams_to_lines(payload)
    lines.sort(key=lambda x: x["ts"], reverse=(d == "backward"))
    truncated = len(lines) > _EXPORT_MAX
    lines = enrich_log_rows(lines[:_EXPORT_MAX])

    from .csv_safe import csv_safe_row

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ts", "container", "line", "ams_code"])
    for row in lines:
        w.writerow(csv_safe_row([row["ts"], row.get("container", ""), row.get("line", ""), row.get("ams_code") or ""]))

    ts_part = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_svc = re.sub(r"[^a-zA-Z0-9_.-]+", "_", svc)[:80]
    filename = f"logs-{safe_svc}-{ts_part}.csv"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
    }
    if truncated:
        headers["X-Export-Truncated"] = "true"
    return Response(content=buf.getvalue().encode("utf-8"), media_type="text/csv; charset=utf-8", headers=headers)


@router.post("/acknowledge")
async def logs_acknowledge(
    body: LogAcknowledgeBody,
    request: Request = None,
    principal: Identity = Depends(require_role("soc_reader")),
):
    """Record that an auditor reviewed logs for a service and time range."""
    await _require_log_store_on()
    if database.acknowledged_logs_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    svc = await _ensure_service_allowed(body.service)
    t_start = _parse_iso8601(body.start_time, field="start_time")
    t_end = _parse_iso8601(body.end_time, field="end_time")
    if t_end <= t_start:
        raise HTTPException(status_code=400, detail="end_time must be after start_time")
    tenant = _principal_tenant(principal)
    filters = body.filters if isinstance(body.filters, dict) else None
    fp = _query_fingerprint(svc, t_start, t_end, filters)
    now = datetime.now(timezone.utc)
    started = {
        "service": svc,
        "start_time": t_start.isoformat(),
        "end_time": t_end.isoformat(),
        "query_fingerprint": fp,
    }
    doc = {
        "tenant_id": tenant,
        "service": svc,
        "created_by": principal.user_id,
        "created_at": now,
        "time_range": {"start": t_start, "end": t_end},
        "filters": filters or {},
        "note": (body.note or "").strip() or None,
        "query_fingerprint": fp,
    }

    async def perform() -> Any:
        return await database.acknowledged_logs_collection.insert_one(doc)

    result = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="logs_mark_reviewed",
        started_details=started,
        perform=perform,
        completed_details=lambda ins: {"acknowledgment_id": str(ins.inserted_id)},
    )
    return {"acknowledged": True, "id": str(result.inserted_id)}


@router.get("/acknowledgments")
async def logs_acknowledgments(
    service: str = Query(..., min_length=1),
    minutes: int = Query(15, ge=1, le=24 * 60),
    principal: Identity = Depends(require_role("soc_reader")),
):
    """List acknowledgments overlapping the requested service and time window."""
    if database.acknowledged_logs_collection is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    svc = await _ensure_service_allowed(service)
    tenant = _principal_tenant(principal)
    roles = set(principal.roles or [])
    end = datetime.now(timezone.utc)
    start = end - timedelta(minutes=minutes)
    q: dict[str, Any] = {
        "service": svc,
        "time_range.start": {"$lt": end},
        "time_range.end": {"$gt": start},
    }
    if "superadmin" not in roles:
        q["tenant_id"] = tenant
    cursor = database.acknowledged_logs_collection.find(q).sort("time_range.start", -1).limit(200)
    items: list[dict[str, Any]] = []
    async for doc in cursor:
        tr = doc.get("time_range") or {}
        items.append(
            {
                "id": str(doc.get("_id")),
                "created_by": doc.get("created_by"),
                "created_at": doc.get("created_at").isoformat()
                if isinstance(doc.get("created_at"), datetime)
                else doc.get("created_at"),
                "service": doc.get("service"),
                "time_range": {
                    "start": tr.get("start").isoformat()
                    if isinstance(tr.get("start"), datetime)
                    else tr.get("start"),
                    "end": tr.get("end").isoformat() if isinstance(tr.get("end"), datetime) else tr.get("end"),
                },
                "filters": doc.get("filters") or {},
                "note": doc.get("note"),
            }
        )
    return {"acknowledgments": items}


@router.post("/delete")
async def logs_delete(
    body: LogDeleteBody,
    request: Request = None,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Submit a Loki delete request for a container and time range (superadmin)."""
    await _require_log_store_on()
    svc = await _ensure_service_allowed(body.service)
    t_start = _parse_iso8601(body.start_time, field="start_time")
    t_end = _parse_iso8601(body.end_time, field="end_time")
    if t_end <= t_start:
        raise HTTPException(status_code=400, detail="end_time must be after start_time")
    tenant = _principal_tenant(principal)
    query = f'{{container="{svc}"}}'
    # Loki delete API expects RFC3339 timestamps (see Grafana Loki logs deletion docs).
    start_rfc = t_start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end_rfc = t_end.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    client = classifier.http_client
    if client is None:
        raise HTTPException(status_code=503, detail="Loki client not initialized")
    url = f"{config.LOKI_URL}/loki/api/v1/delete"
    started = {"service": svc, "start_time": start_rfc, "end_time": end_rfc}

    async def perform() -> str:
        try:
            resp = await client.post(
                url,
                json={"query": query, "start": start_rfc, "end": end_rfc},
                headers={"Content-Type": "application/json"},
            )
        except httpx.RequestError as exc:
            raise _loki_upstream_unavailable(exc) from exc
        if resp.status_code >= 400:
            logger.warning("Loki delete error %s: %s", resp.status_code, resp.text[:500])
            raise _loki_upstream_unavailable(None, http_status=resp.status_code)
        delete_request_id = ""
        if resp.content:
            try:
                body_json = resp.json()
                delete_request_id = str(body_json.get("delete_request_id") or body_json.get("request_id") or "")
            except Exception:
                delete_request_id = ""
        return delete_request_id

    delete_request_id = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="logs_delete_request",
        started_details=started,
        perform=perform,
        completed_details=lambda rid: {"delete_request_id": rid},
    )

    return {
        "delete_request_id": delete_request_id,
        "status": "accepted",
        "message": (
            "Delete request submitted. Logs may still appear until compactor processes the request "
            "(typically within 10 minutes)."
        ),
    }


def _parse_prom_gauge(metrics_text: str, metric_name: str) -> float | None:
    """Return the last scalar sample for ``metric_name`` from Prometheus exposition text."""
    for line in metrics_text.splitlines():
        if line.startswith("#") or not line.startswith(metric_name):
            continue
        if "{" in line and not line.startswith(f"{metric_name}{{"):
            continue
        parts = line.rsplit(" ", 1)
        if len(parts) != 2:
            continue
        try:
            return float(parts[1])
        except ValueError:
            continue
    return None


async def _prom_query_scalar(expr: str) -> float | None:
    """Run an instant PromQL query against the HA Prometheus service (best-effort)."""
    base = (os.getenv("DASHBOARD_PROMETHEUS_URL") or "http://prometheus:9090").rstrip("/")
    client = classifier.http_client
    if client is None:
        return None
    try:
        resp = await client.get(
            f"{base}/api/v1/query",
            params={"query": expr},
            timeout=8.0,
        )
        if resp.status_code >= 400:
            return None
        payload = resp.json()
        results = ((payload.get("data") or {}).get("result")) or []
        if not results:
            return None
        value = results[0].get("value")
        if isinstance(value, (list, tuple)) and len(value) >= 2:
            return float(value[1])
    except (httpx.RequestError, ValueError, TypeError, KeyError):
        return None
    return None


@router.get("/loki/stats")
async def loki_stats(_principal: Identity = Depends(require_role("soc_reader"))):
    """Loki process memory and optional cAdvisor container memory (bytes)."""
    if not _obs_full_on():
        return {
            "ready": False,
            "obs_full": False,
            "honesty": _LOG_STORE_NOT_IN_EDITION,
            "loki_url": None,
        }
    if await _log_store_off_by_choice():
        return {"ready": False, "obs_full": False, "loki_url": None, **_off_by_choice_fields()}
    client = classifier.http_client
    if client is None:
        raise HTTPException(status_code=503, detail="Loki client not initialized")
    loki_base = config.LOKI_URL.rstrip("/")
    if not loki_base.startswith("http"):
        loki_base = f"http://{loki_base}"
    ready = False
    process_rss_bytes: float | None = None
    try:
        ready_resp = await client.get(f"{loki_base}/ready", timeout=5.0)
        body = (ready_resp.text or "").strip().lower()
        ready = ready_resp.status_code == 200 and ("ready" in body or body == "")
    except httpx.RequestError:
        ready = False
    if ready:
        try:
            metrics_resp = await client.get(f"{loki_base}/metrics", timeout=10.0)
            if metrics_resp.status_code < 400:
                process_rss_bytes = _parse_prom_gauge(metrics_resp.text, "process_resident_memory_bytes")
        except httpx.RequestError:
            pass
    container_memory_bytes = await _prom_query_scalar(
        'container_memory_usage_bytes{container_label_com_docker_compose_service="loki"}'
    )
    if container_memory_bytes is None:
        container_memory_bytes = await _prom_query_scalar(
            'container_memory_usage_bytes{name=~".*loki.*"}'
        )
    mem_limit = int(os.getenv("LOKI_MEM_LIMIT_BYTES", str(768 * 1024 * 1024)))
    memory_percent = None
    if process_rss_bytes is not None and mem_limit > 0:
        memory_percent = round(min(100.0, (process_rss_bytes / mem_limit) * 100.0), 2)
    return {
        "ready": ready,
        "loki_url": loki_base,
        "process_resident_memory_bytes": process_rss_bytes,
        "container_memory_bytes": container_memory_bytes,
        "mem_limit_bytes": mem_limit,
        "memory_percent": memory_percent,
    }


class LokiPurgeBody(BaseModel):
    """Delete log lines in Loki for all SWG containers within a trailing time window."""

    hours: int = Field(24, ge=1, le=168, description="Delete logs older than this many hours (within retention)")


@router.post("/loki/purge")
async def loki_purge(
    body: LokiPurgeBody,
    request: Request = None,
    principal: Identity = Depends(require_role("superadmin")),
):
    """Submit asynchronous Loki delete requests for all allowlisted containers (superadmin)."""
    await _refuse_if_off_by_choice()
    t_end = datetime.now(timezone.utc)
    t_start = t_end - timedelta(hours=body.hours)
    start_rfc = t_start.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end_rfc = t_end.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    client = classifier.http_client
    if client is None:
        raise HTTPException(status_code=503, detail="Loki client not initialized")
    url = f"{config.LOKI_URL}/loki/api/v1/delete"
    tenant = _principal_tenant(principal)
    started = {"hours": body.hours, "start": start_rfc, "end": end_rfc}

    async def perform() -> list[dict[str, Any]]:
        submitted: list[dict[str, Any]] = []
        for svc in _sort_log_service_names(config.LOG_SERVICE_ALLOWLIST):
            if _blocked_noise_service_name(svc):
                continue
            query = f'{{container="{svc}"}}'
            try:
                resp = await client.post(
                    url,
                    json={"query": query, "start": start_rfc, "end": end_rfc},
                    headers={"Content-Type": "application/json"},
                )
            except httpx.RequestError as exc:
                raise _loki_upstream_unavailable(exc) from exc
            if resp.status_code >= 400:
                logger.warning("Loki purge error %s for %s: %s", resp.status_code, svc, resp.text[:300])
                submitted.append({"service": svc, "ok": False, "status": resp.status_code})
                continue
            req_id = ""
            if resp.content:
                try:
                    req_id = str((resp.json() or {}).get("delete_request_id") or "")
                except Exception:
                    req_id = ""
            submitted.append({"service": svc, "ok": True, "delete_request_id": req_id})
        return submitted

    submitted = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="loki_purge",
        started_details=started,
        perform=perform,
        completed_details=lambda subs: {"services": len(subs)},
    )
    ok_count = sum(1 for x in submitted if x.get("ok"))
    return {
        "status": "accepted",
        "hours": body.hours,
        "start_time": start_rfc,
        "end_time": end_rfc,
        "submitted": submitted,
        "message": (
            f"Submitted {ok_count}/{len(submitted)} delete requests. "
            "Compactor applies deletes within ~10 minutes; Loki memory may drop after compaction."
        ),
    }
