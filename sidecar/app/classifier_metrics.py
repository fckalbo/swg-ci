"""Prometheus metrics and Triton constants for the classify path."""

import httpx
from prometheus_client import Counter, Gauge, Histogram

total_requests = Counter("http_requests_total", "Total requests processed", ["method", "endpoint"])
verdict_counter = Counter("swg_verdicts_total", "Requests by verdict", ["verdict"])
edge_score_histogram = Histogram("swg_edge_score", "Edge AI score distribution", buckets=[0, 0.2, 0.5, 0.9, 0.99, 0.998, 1.0])
heavy_score_histogram = Histogram("swg_heavy_score", "Heavy AI score distribution", buckets=[0, 0.2, 0.4, 0.6, 0.8, 1.0])
request_duration = Histogram("swg_request_duration_seconds", "Request processing duration")
triage_path_counter = Counter("swg_triage_path_total", "Which triage path was taken", ["path"])
page_fetch_counter = Counter(
    "swg_page_fetch_total",
    "Classify page-text fetch outcomes",
    ["result"],  # ok|empty|timeout|deadline|busy|error|ssrf|disabled|redirect_ssrf
)
milvus_learn_counter = Counter(
    "swg_milvus_learn_total",
    "Confirmed-block Milvus learn outcomes",
    ["result"],  # inserted|error|skipped
)
swg_redis_errors_total = Counter("swg_redis_errors_total", "Total Redis operation errors on classify path")
swg_triton_timeout_total = Counter("swg_triton_timeout_total", "Total Triton timeout failures in classify path")
swg_triton_unavailable_total = Counter(
    "swg_triton_unavailable_total",
    "Triton unreachable/erroring on classify path (degraded verdict, no synthetic score)",
    ["reason"],
)
# W3-P r2 / F-031: redis_exporter-compatible gauges for RedisMemoryHigh.
# Labeled so samples start absent and can be remove()'d on INFO errors (never a fake 0).
# Prometheus scrape adds job/instance; the fixed redis_target label is only for clear/set.
# r3: under Gunicorn multiprocess, Gauge.remove() is a no-op — gate the alert on
# redis_memory_scrape_ok (set every refresh) instead of relying on series absence alone.
_REDIS_MEMORY_TARGET = "primary"
redis_memory_used_bytes = Gauge(
    "redis_memory_used_bytes",
    "Redis used_memory from INFO memory (bytes)",
    ["redis_target"],
    multiprocess_mode="livemax",
)
redis_memory_max_bytes = Gauge(
    "redis_memory_max_bytes",
    "Redis maxmemory from INFO memory (bytes)",
    ["redis_target"],
    multiprocess_mode="livemax",
)
# 1 = last INFO memory scrape succeeded; 0 = failed/unavailable. livemax (max of live
# workers) so max(redis_memory_scrape_ok) == 1 matches the alert gate; livesum would be
# N under GUNICORN_WORKERS>1 and break == 1.
redis_memory_scrape_ok = Gauge(
    "redis_memory_scrape_ok",
    "1 when the last Redis INFO memory scrape succeeded, else 0",
    multiprocess_mode="livemax",
)
# 1 when the last /health probe reached the AI service, 0 when not; unset when the AI
# module is off (Lite). Drives the AiClassificationDown alert (plan WP3).
swg_ai_available = Gauge(
    "swg_ai_available",
    "1 when the AI classification service answered the last health probe",
    multiprocess_mode="mostrecent",
)
swg_triton_circuit_open = Gauge("swg_triton_circuit_open", "1 when this worker's Triton circuit breaker is open")
swg_rbi_unreachable_total = Counter("swg_rbi_unreachable_total", "Total times Goblin hop was unreachable during RBI path")
swg_unhandled_errors_total = Counter(
    "swg_unhandled_errors_total",
    "Errors on critical paths (classify, Triton, etc.)",
    ["component"],
)
swg_policy_verdict_total = Counter(
    "swg_policy_verdict_total",
    "Policy fast-path outcomes before ML (hit_type or unknown)",
    ["hit_type"],
)
swg_classify_path_total = Counter(
    "swg_classify_path_total",
    "Classify request routing: policy_hit, cache_hit, or ml_path",
    ["path"],
)
swg_wasm_shadow_mismatch_total = Counter(
    "swg_wasm_shadow_mismatch_total",
    "Wasm shadow local vs sidecar JSON verdict mismatches",
    ["local_verdict", "sidecar_verdict"],
)
swg_classify_channel_total = Counter(
    "swg_classify_channel_total",
    "Classify requests by ingress channel and path",
    ["channel", "path"],
)
swg_classify_coalesced_waiters_total = Counter(
    "swg_classify_coalesced_waiters_total",
    "Classify requests that waited on an in-flight coalesced result",
    ["scope"],
)
swg_edge_decision_rejected_total = Counter(
    "swg_edge_decision_rejected_total",
    "Edge decision ingest records rejected by validation or dedup",
    ["reason"],
)
swg_activity_record_duplicate_total = Counter(
    "swg_activity_record_duplicate_total",
    "Tunnel/edge Activity records suppressed as duplicate filter record_id",
)
swg_activity_record_conflict_total = Counter(
    "swg_activity_record_conflict_total",
    "Duplicate record_id reused with a different verdict or decided_by",
)
swg_dlp_events_lost_total = Counter(
    "swg_dlp_events_lost_total",
    "DLP events that could not be persisted after bounded retries",
)


def record_classify_channel(*, channel: str, path: str) -> None:
    """Increment low-cardinality channel metric (web|email|api only)."""
    ch = (channel or "web").strip().lower()
    if ch not in ("web", "email", "api"):
        ch = "web"
    swg_classify_channel_total.labels(channel=ch, path=path).inc()


def clear_redis_memory_gauges() -> None:
    """Drop redis_memory_* samples so the series are absent (not zero); mark scrape not ok.

    Under multiprocess mode, remove() is a no-op — scrape_ok=0 is the reliable signal.
    """
    try:
        redis_memory_used_bytes.remove(_REDIS_MEMORY_TARGET)
    except KeyError:
        pass
    try:
        redis_memory_max_bytes.remove(_REDIS_MEMORY_TARGET)
    except KeyError:
        pass
    redis_memory_scrape_ok.set(0)


async def refresh_redis_memory_gauges() -> None:
    """Sample Redis INFO memory into redis_memory_*; clear gauges when unavailable."""
    from . import database

    client = database.redis_client
    if client is None:
        clear_redis_memory_gauges()
        return
    try:
        info = await client.info("memory")
        used = float(info["used_memory"])
        # maxmemory may be 0 when uncapped; still export the truth (alert requires > 0).
        maxmem = float(info.get("maxmemory") or 0)
        redis_memory_used_bytes.labels(redis_target=_REDIS_MEMORY_TARGET).set(used)
        redis_memory_max_bytes.labels(redis_target=_REDIS_MEMORY_TARGET).set(maxmem)
        redis_memory_scrape_ok.set(1)
    except Exception:
        clear_redis_memory_gauges()

# ---------- Threat Intel ----------
THREAT_INTEL_JA3_SET = {"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"}

# ---------- Triton Configuration ----------
from . import config as _config


def _triton_infer_url(model: str) -> str:
    base = (_config.TRITON_URL or "http://swg-triton:8000").rstrip("/")
    return f"{base}/v2/models/{model}/infer"


TRITON_URL_EDGE = _triton_infer_url("edge_ai")
TRITON_URL_HEAVY = _triton_infer_url("heavy_ai")

# Page-text fetch limits (OOM / tarpit protection)
_PAGE_FETCH_MAX_BYTES = 500 * 1024
_PAGE_FETCH_TIMEOUT = httpx.Timeout(3.0)
_PAGE_FETCH_MAX_REDIRECTS = 3
# W6-GREYBAND R2: threads for the page-fetch DNS pin and text extraction (classifier_ml owns the pool).
# Both take milliseconds; only a resolver that does not answer holds one (up to ~10 s). Four stalled
# lookups at once is a resolver outage: a further grey page is "could not check" (RBI), not queued.
_PAGE_FETCH_THREADS = 4
