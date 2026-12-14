"""Prometheus metrics and Triton constants for the classify path."""

import httpx
from prometheus_client import Counter, Histogram

total_requests = Counter("http_requests_total", "Total requests processed", ["method", "endpoint"])
verdict_counter = Counter("swg_verdicts_total", "Requests by verdict", ["verdict"])
edge_score_histogram = Histogram("swg_edge_score", "Edge AI score distribution", buckets=[0, 0.2, 0.3, 0.5, 0.7, 1.0])
heavy_score_histogram = Histogram("swg_heavy_score", "Heavy AI score distribution", buckets=[0, 0.2, 0.4, 0.6, 0.8, 1.0])
request_duration = Histogram("swg_request_duration_seconds", "Request processing duration")
triage_path_counter = Counter("swg_triage_path_total", "Which triage path was taken", ["path"])
swg_redis_errors_total = Counter("swg_redis_errors_total", "Total Redis operation errors on classify path")
swg_triton_timeout_total = Counter("swg_triton_timeout_total", "Total Triton timeout failures in classify path")
swg_kasm_unreachable_total = Counter("swg_kasm_unreachable_total", "Total times Kasm was unreachable during RBI path")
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


def record_classify_channel(*, channel: str, path: str) -> None:
    """Increment low-cardinality channel metric (web|email|api only)."""
    ch = (channel or "web").strip().lower()
    if ch not in ("web", "email", "api"):
        ch = "web"
    swg_classify_channel_total.labels(channel=ch, path=path).inc()

# ---------- Threat Intel ----------
THREAT_INTEL_JA3_SET = {"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"}

# ---------- Triton Configuration ----------
TRITON_URL_EDGE = "http://swg-triton:8000/v2/models/edge_ai/infer"
TRITON_URL_HEAVY = "http://swg-triton:8000/v2/models/heavy_ai/infer"

# Page-text fetch limits (OOM / tarpit protection)
_PAGE_FETCH_MAX_BYTES = 500 * 1024
_PAGE_FETCH_TIMEOUT = httpx.Timeout(3.0)
