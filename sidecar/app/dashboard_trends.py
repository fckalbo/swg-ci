"""W8C-3: named trend charts, retention read from this appliance, and top subjects as pseudonym codes.

Spec ``team/design/console-w8/implementation-spec.md`` §4 / §4.1 and review items R5-R8, R13, R15-R18,
R23-R27.

- ``GET /api/dashboard/trends/meta``: per chart its source, the ranges it can show on this box and why
  the others cannot. Prometheus retention is read from the running Prometheus
  (``/api/v1/status/runtimeinfo`` then ``/api/v1/status/flags``), activity retention from the retention
  settings. Nothing about retention is hard-coded.
- ``GET /api/dashboard/trends/{chart}?range=``: named charts only. Every query (PromQL or Mongo) is built
  here; the client never sends one. Each chart carries its own role gate, checked on the server.
- Verdict totals and blocks come from the database: Prometheus ``swg_verdicts_total`` misses every edge
  (Wasm) decision (metrics audit B5), so those charts never read it.
- ``GET /api/dashboard/top-subjects``: people / PCs by blocks as day-scoped HMAC codes (``soc_reader``);
  ``POST /api/dashboard/subjects/{code}/reveal`` is ``admin_or_soc`` behind the admin write limit, refuses a
  code that matches more than one subject, and writes ``subject.revealed`` to the admin trail before it
  answers (no trail row, no reveal).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import math
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pymongo import errors as pymongo_errors

from . import classifier, config, console_switch, database
from .admin_audit_chain import record_admin_change
from .admin_rate_limit import with_write_limit
from .auth import Identity
from .classifier_io import DECIDED_BY_VALUES
from .policy.source_identity import UNATTRIBUTED, is_service_classifier_sub
from .rbac import principal_has_required_role, require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/dashboard", tags=["dashboard-trends"], dependencies=[Depends(console_switch.require_console_w8)])

#: Ranges the console offers (spec §3.12) → length in seconds, and the bucket each one is drawn with.
RANGES: dict[str, int] = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400}
BUCKETS: dict[str, int] = {"1h": 300, "24h": 3600, "7d": 3600, "30d": 86400, "90d": 86400}

_META_CACHE_TTL_SEC = 600.0
_TREND_CACHE_TTL_SEC = 60.0
_UPSTREAM_CACHE_TTL_SEC = 30.0
_MONGO_TIMEOUT_SEC = 8.0
_PROM_TIMEOUT_SEC = 10.0
_UPSTREAM_PROM_TIMEOUT_SEC = 2.0
#: Same staleness as the ``SyntheticGatewayProbeStale`` alert rule (monitoring/prometheus/alert-rules.yml).
_UPSTREAM_STALE_SEC = 300.0

_WINDOW = "$WINDOW"


@dataclass(frozen=True)
class ChartSpec:
    id: str
    source: str  # "prometheus" | "database"
    gate: str
    unit: str
    label: str
    series: tuple[str, ...] = ()
    #: series id → PromQL with ``$WINDOW`` replaced by the bucket length (Prometheus charts only).
    promql: dict[str, str] = field(default_factory=dict)
    #: extra Mongo ``$match`` on activity rows (database charts only).
    db_match: dict[str, Any] = field(default_factory=dict)
    #: ``verdict`` → series id, or ``decided_by`` (one series per stored value).
    db_key: str = "verdict"
    #: verdict class → series id for ``db_key == "verdict"``.
    verdict_series: dict[str, str] = field(default_factory=dict)


_VERDICT_CLASS_EXPR: dict[str, Any] = {
    "$switch": {
        "branches": [
            {"case": {"$eq": ["$verdict", "allow"]}, "then": "allowed"},
            {
                "case": {
                    "$regexMatch": {"input": {"$toString": {"$ifNull": ["$verdict", ""]}}, "regex": "^block"}
                },
                "then": "blocked",
            },
            {"case": {"$eq": ["$verdict", "rbi"]}, "then": "opened_safely"},
            {"case": {"$eq": ["$verdict", "warn"]}, "then": "warned"},
        ],
        "default": "other",
    }
}

CHARTS: dict[str, ChartSpec] = {
    # R16: same rows as ``verdict-counts`` (database), never ``swg_verdicts_total`` (B5).
    "traffic": ChartSpec(
        id="traffic",
        source="database",
        gate="auditor",
        unit="requests",
        label="Requests (database, activity rows)",
        series=("allowed", "blocked", "opened_safely", "warned"),
        verdict_series={
            "allowed": "allowed",
            "blocked": "blocked",
            "opened_safely": "opened_safely",
            "warned": "warned",
        },
    ),
    # R23: blocks split by the stored ``decided_by`` of each activity row.
    "blocks_by_reason": ChartSpec(
        id="blocks_by_reason",
        source="database",
        gate="auditor",
        unit="requests",
        label="Blocks by what decided them (database, decided_by)",
        db_match={"verdict": {"$regex": "^block"}},
        db_key="decided_by",
    ),
    # R24: "Checked" is a real Prometheus series (``ml_path``).
    "ai_checked": ChartSpec(
        id="ai_checked",
        source="prometheus",
        gate="auditor",
        unit="checks",
        label="Unknown sites checked by AI (Prometheus, ml_path)",
        series=("checked",),
        promql={"checked": 'sum(increase(swg_classify_path_total{path="ml_path"}[$WINDOW]))'},
    ),
    # R24: no Prometheus series isolates AI blocks / warnings; activity rows decided by the AI do.
    "ai_outcomes": ChartSpec(
        id="ai_outcomes",
        source="database",
        gate="auditor",
        unit="requests",
        label="Blocked or warned by the AI check (database, decided_by=ai)",
        series=("blocked_by_ai", "warned_by_ai"),
        db_match={"decided_by": "ai", "verdict": {"$regex": "^(block|warn)"}},
        verdict_series={"blocked": "blocked_by_ai", "warned": "warned_by_ai"},
    ),
    # R17 / R25: AI path only; no daily roll-up exists, so ranges past Prometheus retention are refused.
    "ai_time": ChartSpec(
        id="ai_time",
        source="prometheus",
        gate="auditor",
        unit="seconds",
        label="AI check time (Prometheus, AI path only)",
        series=("p50", "p95"),
        promql={
            "p50": "histogram_quantile(0.5, sum by (le) (rate(swg_request_duration_seconds_bucket[$WINDOW])))",
            "p95": "histogram_quantile(0.95, sum by (le) (rate(swg_request_duration_seconds_bucket[$WINDOW])))",
        },
    ),
}

#: Shown under "What we do not record" (spec §4, §4.1; R18). Never drawn, never offered as a chart.
NOT_RECORDED: tuple[dict[str, str], ...] = (
    {"id": "request_step_latency", "why": "swg_classify_latency_seconds is defined but never observed (B6)"},
    {"id": "ai_check_time_daily", "why": "AI check time lives only in Prometheus; no daily roll-up is stored"},
    {"id": "bytes_sent", "why": "activity rows do not store bytes"},
    {"id": "visit_category", "why": "activity rows store decided_by=category, not the category of each visit"},
    {"id": "model_server_time", "why": "the Triton metrics port is not scraped on every layout (B9)"},
    {"id": "dlp_prometheus_counters", "why": "the dlp-worker has no scrape job (B4); DLP charts use dlp_events"},
    {"id": "database_replica", "why": "no exporter (B11)"},
)

_cache: dict[str, Any] = {}


def _reset_caches() -> None:
    """Drop every in-process cache (tests, and after a retention change)."""
    _cache.clear()


def _cache_get(key: str, ttl: float) -> Any | None:
    hit = _cache.get(key)
    if hit is None:
        return None
    ts, value = hit
    if time.monotonic() - ts > ttl:
        _cache.pop(key, None)
        return None
    return value


def _cache_put(key: str, value: Any) -> None:
    _cache[key] = (time.monotonic(), value)


def _prometheus_base() -> str:
    from .metrics_api import _prometheus_base as base

    return base()


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


# ---------------------------------------------------------------- retention

_DURATION_UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400, "y": 365 * 86400}
_DURATION_RE = re.compile(r"^(?:\d+(?:ms|s|m|h|d|w|y))+$")
_DURATION_PART_RE = re.compile(r"(\d+)(ms|s|m|h|d|w|y)")


def parse_prometheus_duration(raw: object) -> int | None:
    """Seconds in a Prometheus duration (``7d``, ``15d``, ``1w2d``, ``720h``); None when not one, or 0."""
    text = str(raw or "").strip()
    if not _DURATION_RE.match(text):
        return None
    total = sum(int(n) * _DURATION_UNITS[u] for n, u in _DURATION_PART_RE.findall(text))
    return int(total) if total > 0 else None


def _retention_from_runtime(value: object) -> str | None:
    """``storageRetention`` is ``7d``, or ``1GiB or 15d`` when a size limit is also set."""
    for part in str(value or "").split(" or "):
        part = part.strip()
        if parse_prometheus_duration(part):
            return part
    return None


async def _prom_status(client: Any, path: str) -> tuple[bool, dict[str, Any] | None]:
    """(reachable, data) for a Prometheus status endpoint; data None on HTTP error or bad body."""
    try:
        resp = await client.get(f"{_prometheus_base()}{path}", timeout=_PROM_TIMEOUT_SEC)
    except (httpx.HTTPError, OSError, ValueError):
        return False, None
    if resp.status_code >= 400:
        return True, None
    try:
        body = resp.json()
    except ValueError:
        return True, None
    if not isinstance(body, dict) or body.get("status") != "success" or not isinstance(body.get("data"), dict):
        return True, None
    return True, body["data"]


async def prometheus_retention() -> dict[str, Any]:
    """Retention of the running Prometheus: ``{reachable, retention, retention_seconds, read_from}``.

    Read from ``runtimeinfo.storageRetention`` (the effective value), else the
    ``storage.tsdb.retention.time`` flag. When neither names a duration, retention is ``None``
    (unknown): it is never assumed from the layout.
    """
    client = classifier.http_client
    if client is None:
        return {"reachable": False, "retention": None, "retention_seconds": None, "read_from": None}
    reachable, data = await _prom_status(client, "/api/v1/status/runtimeinfo")
    if not reachable:
        return {"reachable": False, "retention": None, "retention_seconds": None, "read_from": None}
    retention = _retention_from_runtime((data or {}).get("storageRetention"))
    read_from = "runtimeinfo" if retention else None
    if retention is None:
        _ok, flags = await _prom_status(client, "/api/v1/status/flags")
        for key in ("storage.tsdb.retention.time", "storage.tsdb.retention"):
            raw = str((flags or {}).get(key) or "").strip()
            if parse_prometheus_duration(raw):
                retention, read_from = raw, "flags"
                break
    return {
        "reachable": True,
        "retention": retention,
        "retention_seconds": parse_prometheus_duration(retention) if retention else None,
        "read_from": read_from,
    }


async def activity_retention_days() -> int:
    """Days of activity rows kept (``TRAFFIC_RETENTION_DAYS``, or the console retention setting)."""
    from .retention_settings import activity_days_for_reads

    # BE-02: saved value over install value; an unreadable overlay falls back to the install value.
    return max(1, int(await activity_days_for_reads()))


async def _retention_facts() -> dict[str, Any]:
    cached = _cache_get("retention", _META_CACHE_TTL_SEC)
    if cached is not None:
        return cached
    prom = await prometheus_retention()
    facts = {"prometheus": prom, "activity_retention_days": await activity_retention_days(), "as_of": _iso(time.time())}
    _cache_put("retention", facts)
    return facts


def _range_info(spec: ChartSpec, rng: str, facts: dict[str, Any]) -> dict[str, Any]:
    seconds = RANGES[rng]
    info: dict[str, Any] = {"source": spec.source, "bucket_seconds": BUCKETS[rng]}
    if spec.source == "prometheus":
        prom = facts["prometheus"]
        if not prom.get("reachable"):
            return {**info, "available": False, "reason": "prometheus_unreachable"}
        kept = prom.get("retention_seconds")
        if kept is None:
            # Unknown retention: only the shortest range, which any running Prometheus still holds.
            if seconds <= 3600:
                return {**info, "available": True}
            return {**info, "available": False, "reason": "prometheus_retention_unknown"}
        if seconds > kept:
            return {**info, "available": False, "reason": "prometheus_retention", "kept": prom.get("retention")}
        return {**info, "available": True}
    days = int(facts["activity_retention_days"])
    if seconds > days * 86400:
        return {**info, "available": False, "reason": "database_retention", "kept": f"{days}d"}
    return {**info, "available": True}


def _chart_meta(spec: ChartSpec, facts: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": spec.id,
        "source": spec.source,
        "unit": spec.unit,
        "label": spec.label,
        "series": list(spec.series),
        "ranges": {rng: _range_info(spec, rng, facts) for rng in RANGES},
    }


@router.get("/trends/meta")
async def trends_meta(principal: Identity = Depends(require_role("console"))):
    """Sources, retention and allowed ranges per chart, for the charts this principal may read."""
    facts = await _retention_facts()
    charts = [
        _chart_meta(spec, facts) for spec in CHARTS.values() if principal_has_required_role(principal, spec.gate)
    ]
    return {
        "prometheus": facts["prometheus"],
        "database": {"activity_retention_days": facts["activity_retention_days"]},
        "ranges": list(RANGES),
        "charts": charts,
        "not_recorded": [dict(item) for item in NOT_RECORDED],
        "as_of": facts["as_of"],
    }


# ---------------------------------------------------------------- trend data


def _bucket_starts(rng: str, now: float) -> list[int]:
    bucket = BUCKETS[rng]
    n = RANGES[rng] // bucket
    current = int(now // bucket * bucket)
    return [current - (n - 1 - i) * bucket for i in range(n)]


def _as_epoch(value: Any) -> int | None:
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    return None


def _gaps(series: list[dict[str, Any]], bucket: int) -> list[list[int]]:
    """Runs of buckets where no series has a value: ``[[from, to], …]`` (to = end of the last bucket)."""
    if not series:
        return []
    out: list[list[int]] = []
    start: int | None = None
    prev: int | None = None
    for idx, point in enumerate(series[0]["points"]):
        ts = point[0]
        empty = all(s["points"][idx][1] is None for s in series)
        if empty and start is None:
            start = ts
        if not empty and start is not None:
            out.append([start, int(prev) + bucket])
            start = None
        prev = ts
    if start is not None and prev is not None:
        out.append([start, int(prev) + bucket])
    return out


def _date_trunc(bucket: int) -> dict[str, Any]:
    if bucket == 86400:
        return {"date": "$timestamp", "unit": "day", "timezone": "UTC"}
    if bucket == 3600:
        return {"date": "$timestamp", "unit": "hour", "timezone": "UTC"}
    return {"date": "$timestamp", "unit": "minute", "binSize": bucket // 60, "timezone": "UTC"}


def _decided_by_series_id(value: Any) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return "not_recorded"
    text = str(value).strip()
    return text if text in DECIDED_BY_VALUES else "other"


async def _database_series(spec: ChartSpec, rng: str, tenant: str, facts: dict[str, Any]) -> dict[str, Any]:
    coll = database.mongo_collection
    if coll is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    now = time.time()
    bucket = BUCKETS[rng]
    starts = _bucket_starts(rng, now)
    since = datetime.fromtimestamp(starts[0], tz=timezone.utc)
    match: dict[str, Any] = {**spec.db_match, "timestamp": {"$gte": since}, "tenant_id": tenant}
    key: Any = "$decided_by" if spec.db_key == "decided_by" else _VERDICT_CLASS_EXPR
    pipeline = [
        {"$match": match},
        {"$group": {"_id": {"t": {"$dateTrunc": _date_trunc(bucket)}, "k": key}, "count": {"$sum": 1}}},
    ]
    try:
        cursor = coll.aggregate(pipeline, maxTimeMS=int(_MONGO_TIMEOUT_SEC * 1000))
        rows = await asyncio.wait_for(cursor.to_list(length=None), timeout=_MONGO_TIMEOUT_SEC)
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="MongoDB trend query timed out") from exc
    except pymongo_errors.PyMongoError as exc:
        logger.warning("trend %s aggregation failed: %s", spec.id, exc)
        raise HTTPException(status_code=503, detail="MongoDB aggregation failed") from exc

    counts: dict[str, dict[int, int]] = {}
    for row in rows:
        rid = row.get("_id") or {}
        ts = _as_epoch(rid.get("t"))
        if ts is None:
            continue
        if spec.db_key == "decided_by":
            sid = _decided_by_series_id(rid.get("k"))
        else:
            sid = spec.verdict_series.get(str(rid.get("k") or ""))
            if sid is None:
                continue
        per = counts.setdefault(sid, {})
        per[ts] = per.get(ts, 0) + int(row.get("count") or 0)

    if spec.db_key == "decided_by":
        order = sorted(DECIDED_BY_VALUES) + ["other", "not_recorded"]
        series_ids = [sid for sid in order if sid in counts]
    else:
        series_ids = list(spec.series)

    cutoff = now - int(facts["activity_retention_days"]) * 86400
    series = []
    for sid in series_ids:
        per = counts.get(sid, {})
        # Buckets older than the activity retention are not recorded: null, never zero.
        points = [[t, (per.get(t, 0) if t >= cutoff else None)] for t in starts]
        series.append({"id": sid, "points": points})
    return {"available": True, "series": series, "gaps": _gaps(series, bucket)}


def _prom_value(raw: Any) -> float | None:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    if math.isnan(value) or math.isinf(value):
        return None
    return value


async def _prom_matrix(client: Any, expr: str, *, start: int, end: int, step: int) -> tuple[str, dict[int, float | None]]:
    """("ok" | "unreachable" | "error", {eval_ts: value})."""
    try:
        resp = await client.get(
            f"{_prometheus_base()}/api/v1/query_range",
            params={"query": expr, "start": start, "end": end, "step": step},
            timeout=_PROM_TIMEOUT_SEC,
        )
    except (httpx.HTTPError, OSError, ValueError):
        return "unreachable", {}
    if resp.status_code >= 400:
        return "error", {}
    try:
        body = resp.json()
    except ValueError:
        return "error", {}
    if not isinstance(body, dict) or body.get("status") != "success":
        return "error", {}
    out: dict[int, float | None] = {}
    for result in ((body.get("data") or {}).get("result")) or []:
        for pair in result.get("values") or []:
            if not isinstance(pair, (list, tuple)) or len(pair) < 2:
                continue
            try:
                ts = int(round(float(pair[0])))
            except (TypeError, ValueError):
                continue
            out[ts] = _prom_value(pair[1])
        break  # the named queries aggregate to one series
    return "ok", out


async def _prometheus_series(spec: ChartSpec, rng: str) -> dict[str, Any]:
    client = classifier.http_client
    if client is None:
        return {"available": False, "reason": "prometheus_unreachable", "series": [], "gaps": []}
    step = BUCKETS[rng]
    n = RANGES[rng] // step
    end = int(time.time() // step * step)
    evals = [end - (n - 1 - i) * step for i in range(n)]
    window = f"{step}s"
    results = await asyncio.gather(
        *[
            _prom_matrix(client, spec.promql[sid].replace(_WINDOW, window), start=evals[0], end=evals[-1], step=step)
            for sid in spec.series
        ]
    )
    states = {state for state, _ in results}
    if "unreachable" in states:
        return {"available": False, "reason": "prometheus_unreachable", "series": [], "gaps": []}
    if "error" in states:
        return {"available": False, "reason": "prometheus_error", "series": [], "gaps": []}
    series = []
    for sid, (_state, values) in zip(spec.series, results):
        # The value at evaluation time T counts the bucket that started at T - step.
        series.append({"id": sid, "points": [[t - step, values.get(t)] for t in evals]})
    return {"available": True, "series": series, "gaps": _gaps(series, step)}


@router.get("/trends/{chart}")
async def trend_chart(
    chart: str,
    range_: str = Query("24h", alias="range", description="1h | 24h | 7d | 30d | 90d"),
    principal: Identity = Depends(require_role("console")),
):
    """One named chart. Queries are fixed on the server; no query text is accepted from the client."""
    spec = CHARTS.get(chart)
    if spec is None:
        raise HTTPException(status_code=404, detail="unknown chart")
    if not principal_has_required_role(principal, spec.gate):
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    if range_ not in RANGES:
        raise HTTPException(status_code=422, detail={"code": "bad_range", "allowed": list(RANGES)})
    facts = await _retention_facts()
    info = _range_info(spec, range_, facts)
    if not info["available"] and info.get("reason") != "prometheus_unreachable":
        raise HTTPException(
            status_code=422,
            detail={"code": "range_unavailable", "reason": info.get("reason"), "kept": info.get("kept")},
        )
    tenant = _tenant(principal)
    cache_key = f"trend:{spec.id}:{range_}:{tenant}"
    cached = _cache_get(cache_key, _TREND_CACHE_TTL_SEC)
    if cached is not None:
        return cached
    if spec.source == "database":
        data = await _database_series(spec, range_, tenant, facts)
    else:
        data = await _prometheus_series(spec, range_)
    out = {
        "chart": spec.id,
        "range": range_,
        "source": spec.source,
        "unit": spec.unit,
        "label": spec.label,
        "bucket_seconds": BUCKETS[range_],
        "timezone": "UTC",
        "recorded": True,
        "as_of": _iso(time.time()),
        **data,
    }
    if out["available"]:
        _cache_put(cache_key, out)
    return out


# ---------------------------------------------------------------- R5 upstream probe


async def _prom_instant(client: Any, expr: str) -> tuple[str, float | None]:
    try:
        resp = await client.get(
            f"{_prometheus_base()}/api/v1/query", params={"query": expr}, timeout=_UPSTREAM_PROM_TIMEOUT_SEC
        )
    except (httpx.HTTPError, OSError, ValueError):
        return "unreachable", None
    if resp.status_code >= 400:
        return "unreachable", None
    try:
        body = resp.json()
    except ValueError:
        return "unreachable", None
    result = ((body or {}).get("data") or {}).get("result") or []
    if not result:
        return "ok", None
    value = result[0].get("value") or []
    return "ok", _prom_value(value[1]) if len(value) >= 2 else None


async def collect_upstream_status() -> dict[str, Any]:
    """Internet / upstream from the synthetic gateway probe (FA-058), never assumed.

    ``not_set_up``: no probe series (the probe is not installed by default, B10 / LABA-05);
    ``not_measured``: Prometheus did not answer; ``stale``: last run older than 5 min;
    ``ok`` / ``down``: the allow leg through the data-plane proxy answered / did not.
    """
    cached = _cache_get("upstream", _UPSTREAM_CACHE_TTL_SEC)
    if cached is not None:
        return cached
    base = {"source": "synthetic_gateway_probe", "plane": "data", "checked_at": None}
    client = classifier.http_client
    out: dict[str, Any]
    if client is None:
        out = {**base, "status": "not_measured", "reason": "prometheus_unreachable"}
    else:
        state, ts = await _prom_instant(client, "max(swg_synthetic_gateway_probe_timestamp)")
        if state != "ok":
            out = {**base, "status": "not_measured", "reason": "prometheus_unreachable"}
        elif ts is None:
            out = {**base, "status": "not_set_up"}
        elif time.time() - ts > _UPSTREAM_STALE_SEC:
            out = {**base, "status": "stale", "checked_at": _iso(ts)}
        else:
            state, up = await _prom_instant(client, 'min(swg_synthetic_gateway_up{probe="allow"})')
            if state != "ok" or up is None:
                out = {**base, "status": "not_measured", "checked_at": _iso(ts), "reason": "no_allow_leg"}
            else:
                out = {**base, "status": "ok" if up >= 1 else "down", "checked_at": _iso(ts)}
    _cache_put("upstream", out)
    return out


# ---------------------------------------------------------------- top subjects (pseudonymised)

_SUBJECT_KINDS = {"user": ("U", "$user_id"), "pc": ("P", "$device_id")}
_SUBJECT_RANGES = ("1h", "24h", "7d", "30d", "90d")
_PSEUDONYM_LABEL = b"amastan-subject-pseudonym-key-v1"
_NOT_A_PERSON = frozenset({"anonymous", UNATTRIBUTED, "(no user)", "-"})
#: Base32 characters per code: 16 = 80 bits, so a collision among even 10^5 subjects a day is ~4e-15.
_CODE_CHARS = 16
#: Most subject groups one aggregate returns (top-k sort in Mongo); more means the window was cut.
_SUBJECT_GROUP_CAP = 20000


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _pseudonym_key() -> bytes | None:
    """HMAC key from the appliance's own secret (``JWT_SECRET_KEY`` or the JWT private key), never a
    public string: without one there are no codes (503), so a code cannot be recomputed off the box."""
    material = (getattr(config, "JWT_SECRET_KEY", None) or "").encode("utf-8")
    if not material:
        try:
            from . import jwt_tokens

            pem = jwt_tokens._load_jwt_private_key()
            material = pem if isinstance(pem, bytes) else str(pem or "").encode("utf-8")
        except Exception:  # noqa: BLE001 - absence is answered with 503 below
            material = b""
    if not material:
        return None
    return hmac.new(material, _PSEUDONYM_LABEL, hashlib.sha256).digest()


def subject_code(key: bytes, *, day: str, tenant: str, kind: str, subject: str) -> str:
    prefix = _SUBJECT_KINDS[kind][0]
    mac = hmac.new(key, f"{day}|{tenant}|{kind}|{subject}".encode("utf-8"), hashlib.sha256).digest()
    return f"{prefix}-{base64.b32encode(mac).decode('ascii')[:_CODE_CHARS]}"


def _is_attributed(kind: str, subject: Any) -> bool:
    if not isinstance(subject, str) or not subject.strip():
        return False
    if kind == "user":
        low = subject.strip().lower()
        return low not in _NOT_A_PERSON and not is_service_classifier_sub(subject)
    return True


def _validate_subject_query(by: str, kind: str, rng: str) -> None:
    if by != "blocks":
        raise HTTPException(
            status_code=422,
            detail={"code": "not_measured", "detail": "only by=blocks is recorded (bytes are not stored)"},
        )
    if kind not in _SUBJECT_KINDS:
        raise HTTPException(status_code=422, detail={"code": "bad_kind", "allowed": list(_SUBJECT_KINDS)})
    if rng not in _SUBJECT_RANGES:
        raise HTTPException(status_code=422, detail={"code": "bad_range", "allowed": list(_SUBJECT_RANGES)})


async def _subject_groups(kind: str, rng: str, tenant: str) -> tuple[list[dict[str, Any]], bool]:
    """Block counts per subject in the window, largest first, at most ``_SUBJECT_GROUP_CAP`` groups.
    The bool says whether every group fitted (``False``: the window was cut)."""
    days = await activity_retention_days()
    if RANGES[rng] > days * 86400:
        raise HTTPException(
            status_code=422,
            detail={"code": "range_unavailable", "reason": "database_retention", "kept": f"{days}d"},
        )
    coll = database.mongo_collection
    if coll is None:
        raise HTTPException(status_code=503, detail="MongoDB not available")
    since = datetime.fromtimestamp(time.time() - RANGES[rng], tz=timezone.utc)
    field_expr = _SUBJECT_KINDS[kind][1]
    group: dict[str, Any] = {"_id": field_expr, "count": {"$sum": 1}}
    if kind == "pc":
        group["name"] = {"$max": "$source_hostname"}
    pipeline = [
        {"$match": {"timestamp": {"$gte": since}, "verdict": {"$regex": "^block"}, "tenant_id": tenant}},
        {"$group": group},
        {"$sort": {"count": -1, "_id": 1}},
        {"$limit": _SUBJECT_GROUP_CAP + 1},
    ]
    try:
        cursor = coll.aggregate(pipeline, maxTimeMS=int(_MONGO_TIMEOUT_SEC * 1000))
        rows = await asyncio.wait_for(cursor.to_list(length=_SUBJECT_GROUP_CAP + 1), timeout=_MONGO_TIMEOUT_SEC)
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="MongoDB top-subjects query timed out") from exc
    except pymongo_errors.PyMongoError as exc:
        logger.warning("top-subjects aggregation failed: %s", exc)
        raise HTTPException(status_code=503, detail="MongoDB aggregation failed") from exc
    return rows[:_SUBJECT_GROUP_CAP], len(rows) <= _SUBJECT_GROUP_CAP


def _require_key() -> bytes:
    key = _pseudonym_key()
    if key is None:
        raise HTTPException(status_code=503, detail="pseudonym key not available on this appliance")
    return key


@router.get("/top-subjects")
async def top_subjects(
    by: str = Query("blocks"),
    kind: str = Query("user", description="user | pc"),
    range_: str = Query("24h", alias="range"),
    limit: int = Query(10, ge=1, le=50),
    principal: Identity = Depends(require_role("soc_reader")),
):
    """People or PCs by blocks, as codes that change every day (UTC). No name, department or PC name."""
    _validate_subject_query(by, kind, range_)
    key = _require_key()
    tenant = _tenant(principal)
    rows, complete = await _subject_groups(kind, range_, tenant)
    day = _utc_day()
    unattributed = 0
    items: list[dict[str, Any]] = []
    for row in rows:
        count = int(row.get("count") or 0)
        subject = row.get("_id")
        if not _is_attributed(kind, subject):
            unattributed += count
            continue
        items.append({"code": subject_code(key, day=day, tenant=tenant, kind=kind, subject=subject.strip()), "count": count})
    # Ties break on the code, never on the name (the order must not hint at who is who).
    items.sort(key=lambda i: (-i["count"], i["code"]))
    return {
        "by": by,
        "kind": kind,
        "range": range_,
        "source": "database",
        "items": items[:limit],
        "unattributed_blocks": unattributed,
        "window_complete": complete,
        "codes_valid_for": day,
        "as_of": _iso(time.time()),
    }


@router.post("/subjects/{code}/reveal")
async def reveal_subject(
    code: str,
    request: Request,
    kind: str = Query("user", description="user | pc"),
    range_: str = Query("24h", alias="range"),
    principal: Identity = Depends(with_write_limit("admin_or_soc")),
):
    """Who a code stands for (today's codes only). Written to the admin trail before it is answered.
    Fails closed: a code that matches two subjects, or a window too large to check every subject, is
    refused rather than resolved to one person."""
    _validate_subject_query("blocks", kind, range_)
    key = _require_key()
    tenant = _tenant(principal)
    rows, complete = await _subject_groups(kind, range_, tenant)
    if not complete:
        raise HTTPException(
            status_code=422,
            detail={"code": "too_many_subjects", "detail": "cannot prove this code is unique; use a shorter range"},
        )
    day = _utc_day()
    matches: dict[str, dict[str, Any]] = {}
    for row in rows:
        subject = row.get("_id")
        if not _is_attributed(kind, subject):
            continue
        if hmac.compare_digest(subject_code(key, day=day, tenant=tenant, kind=kind, subject=subject.strip()), code):
            matches.setdefault(subject.strip(), row)
    if not matches:
        raise HTTPException(status_code=404, detail="no subject with this code in this window today")
    if len(matches) > 1:
        logger.warning("subject code matches %d subjects; reveal refused", len(matches))
        raise HTTPException(
            status_code=409,
            detail={"code": "ambiguous_code", "detail": "this code matches more than one subject; reveal refused"},
        )
    subject, match = next(iter(matches.items()))
    details: dict[str, Any] = {"code": code, "kind": kind, "range": range_, "subject": subject}
    try:
        await record_admin_change(
            request,
            user_id=str(principal.user_id or "unknown"),
            tenant_id=tenant,
            action="subject.revealed",
            details=details,
        )
    except Exception as exc:  # noqa: BLE001 - no trail row, no reveal
        logger.error("subject.revealed trail write failed; reveal refused: %s", exc)
        raise HTTPException(status_code=503, detail="audit trail unavailable; reveal refused") from exc
    out: dict[str, Any] = {"code": code, "kind": kind, "subject": subject}
    if kind == "pc" and match.get("name"):
        out["name"] = str(match["name"])
    return out
