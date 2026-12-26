"""Environment-driven sidecar configuration (Redis, Mongo, JWT, workers, observability)."""

import logging
import os

AUDIT_CHAIN_SIGNING_KEY = os.getenv("AUDIT_CHAIN_SIGNING_KEY", "")
import secrets
import bcrypt

logger = logging.getLogger(__name__)

# ---------- Goblin hop (RBI) ----------
GOBLIN_HOP_URL = (os.getenv("GOBLIN_HOP_URL") or "").strip().rstrip("/")
GOBLIN_HOP_TOKEN_FILE = (os.getenv("GOBLIN_HOP_TOKEN_FILE") or "").strip()
GOBLIN_HOP_CA_FILE = (os.getenv("GOBLIN_HOP_CA_FILE") or "").strip()
GOBLIN_HOP_ALLOW_LOCAL = (os.getenv("GOBLIN_HOP_ALLOW_LOCAL") or "").strip().lower() in (
    "1",
    "true",
    "yes",
)
GOBLIN_LICENCE_MAX_SESSIONS = int(os.getenv("GOBLIN_LICENCE_MAX_SESSIONS", "2"))
# Sidecar-enforced RBI pool / UX limits.
RBI_MAX_SESSIONS = int(os.getenv("RBI_MAX_SESSIONS", "2"))
RBI_MAX_SESSIONS_PER_USER = int(os.getenv("RBI_MAX_SESSIONS_PER_USER", "1"))
RBI_DEFAULT_MINUTES = int(os.getenv("RBI_DEFAULT_MINUTES", "30"))
RBI_MAX_MINUTES = int(os.getenv("RBI_MAX_MINUTES", "240"))
ISOLATE_RESERVE_MIB = max(0, int(os.getenv("ISOLATE_RESERVE_MIB", "12288") or "12288"))
ISOLATE_RESERVE_CPU = max(0.0, float(os.getenv("ISOLATE_RESERVE_CPU", "4") or "4"))
RBI_REAPER_SECONDS = int(os.getenv("RBI_REAPER_SECONDS", "30"))
RBI_INSPECT_MINUTES = int(os.getenv("RBI_INSPECT_MINUTES", "20"))
RBI_USER_MAX_MINUTES = int(os.getenv("RBI_USER_MAX_MINUTES", "30"))
RBI_USER_DEFAULT_MINUTES = int(os.getenv("RBI_USER_DEFAULT_MINUTES", "15"))
RBI_USER_MAX_PER_USER = int(os.getenv("RBI_USER_MAX_PER_USER", "1"))
RBI_USER_RATE_PER_HOUR = int(os.getenv("RBI_USER_RATE_PER_HOUR", "3"))
RBI_MAX_ANON_SESSIONS_PER_IP = max(1, int(os.getenv("RBI_MAX_ANON_SESSIONS_PER_IP", "3")))
_RBI_OVERFLOW_RAW = (os.getenv("RBI_OVERFLOW_ACTION") or "busy_page").strip().lower()
RBI_OVERFLOW_ACTION = _RBI_OVERFLOW_RAW if _RBI_OVERFLOW_RAW in ("busy_page", "degrade") else "busy_page"
SAAS_RBI_MINUTES = int(os.getenv("SAAS_RBI_MINUTES", "15"))
# W3-R2 honesty: claim "content is filtered" only after the Wave 3 proof VM column is green.
# Defaults off; set RBI_GATEWAY_POLICY_PROVEN=1 on the proof/appliance once acceptance passes.
RBI_GATEWAY_POLICY_PROVEN = (os.getenv("RBI_GATEWAY_POLICY_PROVEN") or "").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)

# ---------- Dynamic Whitelist Learner Configuration ----------
LEARNER_AUTO_MODE = os.getenv("LEARNER_AUTO_MODE", "true").lower() == "true"
LEARNER_DRY_RUN = os.getenv("LEARNER_DRY_RUN", "true").lower() == "true"
LEARNER_THRESHOLD = int(os.getenv("LEARNER_THRESHOLD", "3"))
LEARNER_WINDOW_MINUTES = int(os.getenv("LEARNER_WINDOW_MINUTES", "15"))
LEARNER_SCHEDULE_SECONDS = int(os.getenv("LEARNER_SCHEDULE_SECONDS", "300"))
def _comma_suffix_set(env_name: str, default: str) -> set[str]:
    return {s.strip().lower() for s in os.getenv(env_name, default).split(",") if s.strip()}


PRE_APPROVED_TLDS = _comma_suffix_set(
    "PRE_APPROVED_TLDS",
    "googlevideo.com,ytimg.com,ggpht.com,googleapis.com,googleusercontent.com,gstatic.com",
)

# Dedicated vendor CDN zones (safe for *.suffix allow at L2/L1).
CDN_DEDICATED_SUFFIXES = _comma_suffix_set(
    "CDN_DEDICATED_SUFFIXES",
    "googlevideo.com,ytimg.com,ggpht.com,googleapis.com,googleusercontent.com,gstatic.com",
)

# Multi-tenant shared edge zones — stored for observability; never L2 allow-by-suffix alone.
CDN_SHARED_SUFFIXES = _comma_suffix_set(
    "CDN_SHARED_SUFFIXES",
    "cloudfront.net,akamai.net,fastly.net,azureedge.net,workers.dev,pages.dev,github.io",
)

# ---------- Offline Heavy AI Configuration ----------
OFFLINE_HEAVY_ENABLED = os.getenv("OFFLINE_HEAVY_ENABLED", "true").lower() == "true"
OFFLINE_HEAVY_BLOCK_TTL_SECONDS = int(os.getenv("OFFLINE_HEAVY_BLOCK_TTL_SECONDS", "86400"))
OFFLINE_HEAVY_STREAM_MAXLEN = int(os.getenv("OFFLINE_HEAVY_STREAM_MAXLEN", "1000"))
OFFLINE_HEAVY_STREAM_NAME = "offline_heavy_stream"
OFFLINE_HEAVY_CONSUMER_GROUP = "offline_heavy_group"
# DistilBERT (2026-11-10): keep3 rollback is EDGE_FETCH_BELOW=0.3 EDGE_BLOCK_AT=0.7 HEAVY_AI_IN_DECISION=0.
# FETCH_BELOW=0.99 keeps Tranco page-fetch in a thin grey band (scores pile near 1.0; 0.5 would fetch ~38%).
# BLOCK_AT=0.998 is the ≤2% Tranco FPR cut from docs/audits/ai-retrain-2026-11-10.
KEEP3_EDGE_FETCH_BELOW = 0.3
KEEP3_EDGE_BLOCK_AT = 0.7
EDGE_FETCH_BELOW = float(os.getenv("EDGE_FETCH_BELOW", "0.99"))
EDGE_BLOCK_AT = float(os.getenv("EDGE_BLOCK_AT", "0.998"))
# Trained DeBERTa page model is in the grey band. 0 = Milvus-only (keep3 / untrained heavy).
HEAVY_AI_IN_DECISION = os.getenv("HEAVY_AI_IN_DECISION", "1").strip().lower() in ("1", "true", "yes")

# ---------- D14: AI-only suspicion → warning page + "Continue" ----------
# warn (default) = warning page with Continue; block = old hard block. Lists / threat feeds always block.
AI_ONLY_ACTION = "block" if (os.getenv("AI_ONLY_ACTION") or "warn").strip().lower() == "block" else "warn"
# How long one user's "Continue" for one host is remembered.
WARN_PROCEED_TTL_SECONDS = int(os.getenv("WARN_PROCEED_TTL_SECONDS", str(8 * 3600)))
OFFLINE_HEAVY_CONSUMER_NAME = os.getenv("OFFLINE_HEAVY_CONSUMER_NAME", f"sidecar-{os.getpid()}")
OFFLINE_HEAVY_DLQ_STREAM_NAME = "offline_heavy_dlq"
OFFLINE_HEAVY_RETRY_HASH = "swg:worker_retries"

# ---------- Threat Feed Configuration ----------
THREAT_FEED_ENABLED = os.getenv("THREAT_FEED_ENABLED", "true").lower() == "true"
THREAT_FEED_INTERVAL_SECONDS = int(os.getenv("THREAT_FEED_INTERVAL_SECONDS", "3600"))
THREAT_FEED_BLOCK_TTL_SECONDS = int(os.getenv("THREAT_FEED_BLOCK_TTL_SECONDS", "172800"))
THREAT_FEED_MAX_URLS = int(os.getenv("THREAT_FEED_MAX_URLS", "10000"))
THREAT_FEED_SOURCES = {
    "urlhaus": "https://urlhaus.abuse.ch/downloads/text_online/",
    "openphish": "https://openphish.com/feed.txt",
}
THREAT_FEED_KEY_PREFIX = "swg:blocklist:threat_feed:"
THREAT_FEED_INDEX_SET = "swg:blocklist:threat_feed:index"

# ---------- Intel facade (M1 PR3) — wraps threat-fetcher + air-gap mirror ----------
FF_INTEL_ENABLED = os.getenv("FF_INTEL_ENABLED", "").lower() in ("1", "true", "yes")
INTEL_AIRGAP_MODE = os.getenv("INTEL_AIRGAP_MODE", "").lower() in ("1", "true", "yes")
INTEL_FALLBACK_MIRROR = os.getenv("INTEL_FALLBACK_MIRROR", "true").lower() in ("1", "true", "yes")
INTEL_MIRROR_DIR = (os.getenv("INTEL_MIRROR_DIR") or "/data/intel/mirror").strip()
INTEL_PUSH_BLOCKY = os.getenv("INTEL_PUSH_BLOCKY", "").lower() in ("1", "true", "yes")
INTEL_BLOCKY_LIST_PATH = (os.getenv("INTEL_BLOCKY_LIST_PATH") or "/data/blocky/intel-ioc.txt").strip()
INTEL_BLOCKY_DOMAIN_CAP = int(os.getenv("INTEL_BLOCKY_DOMAIN_CAP", "5000"))
# R28-B: freshness SLO for intel feed stale badges (default 24h)
INTEL_FRESHNESS_SLO_SECONDS = int(os.getenv("INTEL_FRESHNESS_SLO_SECONDS", "86400"))
# OPS-06: the leader syncs intel every THREAT_FEED_INTERVAL_SECONDS (+ up to 10 % jitter). After a
# failed sync it retries after this delay, doubling up to the interval.
INTEL_SYNC_RETRY_SECONDS = int(os.getenv("INTEL_SYNC_RETRY_SECONDS", "300"))

# ---------- Trap-page warn (road_27 lite) — local IOC / demo; warn-only ----------
# Default on so Admin/CLI surfaces are honest "warn_ready" without compose churn.
FF_PHISH_WARN_ENABLED = os.getenv("FF_PHISH_WARN_ENABLED", "1").lower() in ("1", "true", "yes")
PHISH_WARN_DEMO_HOSTS = (os.getenv("PHISH_WARN_DEMO_HOSTS") or "trap.example,phish.test.lab").strip()
# Alias noted in merge 81; intercept gated separately via FF_TRAP_WARN_INTERCEPT (default false).

# ---------- PR20 DLP compliance / to-do queue (Licensed) — default OFF (Community) ----------
# Operator workflow over dlp_cases — not CRM / not ticketing. Lab verify may set true.
FF_DLP_QUEUE = os.getenv("FF_DLP_QUEUE", "").lower() in ("1", "true", "yes")

# ---------- PII Redaction Configuration ----------
PII_REDACTION_ENABLED = os.getenv("PII_REDACTION_ENABLED", "true").lower() == "true"
PII_REDACTION_MASK = os.getenv("PII_REDACTION_MASK", "[REDACTED]")

# ---------- Tracing Configuration ----------
TRACING_ENABLED = os.getenv("TRACING_ENABLED", "true").lower() == "true"
OTEL_EXPORTER_OTLP_ENDPOINT = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel-collector:4317")
OTEL_SERVICE_NAME = os.getenv("OTEL_SERVICE_NAME", "swg-sidecar")

# ---------- Admin Authentication Configuration ----------
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")

# ---------- Caching ----------
CACHE_TTL = 60

# ---------- Whitelist in-memory replica (Redis = source of truth) ----------
# /classify checks local frozenset + small overlay (sub-ms); SMEMBERS refresh uses long timeout.
WHITELIST_LOCAL_ENABLED = os.getenv("WHITELIST_LOCAL_ENABLED", "true").lower() in ("1", "true", "yes")
WHITELIST_BOOTSTRAP_TENANTS = [
    t.strip()
    for t in (os.getenv("WHITELIST_BOOTSTRAP_TENANTS") or "global").split(",")
    if t.strip()
]
WHITELIST_PUBSUB_CHANNEL = (os.getenv("WHITELIST_PUBSUB_CHANNEL") or "swg:whitelist:events").strip()
WHITELIST_PUBSUB_ENABLED = os.getenv("WHITELIST_PUBSUB_ENABLED", "true").lower() in ("1", "true", "yes")
# Full-set refresh interval (seconds). 0 = disable periodic SMEMBERS (Pub/Sub + startup + admin/backup hooks only).
WHITELIST_POLL_SECONDS = int(os.getenv("WHITELIST_POLL_SECONDS", "120"))
WHITELIST_LOAD_TIMEOUT_SECONDS = int(os.getenv("WHITELIST_LOAD_TIMEOUT_SECONDS", "120"))
# Fold overlay into Redis snapshot when too many pub/sub adds queue up (rare if writers publish reload after bulk).
WHITELIST_OVERLAY_MAX = int(os.getenv("WHITELIST_OVERLAY_MAX", "50000"))

# Optional Security Activity rows for whitelist allows (async + per-worker dedup).
# Off by default so high-volume proxy allowlists do not flood Mongo.
LOG_WHITELIST_HITS = os.getenv("LOG_WHITELIST_HITS", "false").lower() in ("1", "true", "yes")
# Min seconds between traffic-log writes per tenant+domain on one worker (0 = log every hit).
LOG_WHITELIST_HITS_DEDUP_SECONDS = int(os.getenv("LOG_WHITELIST_HITS_DEDUP_SECONDS", "300"))

# ---------- Blocklist in-memory replica (Redis = source of truth) ----------
BLOCKLIST_LOCAL_ENABLED = os.getenv("BLOCKLIST_LOCAL_ENABLED", "true").lower() in ("1", "true", "yes")
BLOCKLIST_BOOTSTRAP_TENANTS = [
    t.strip()
    for t in (os.getenv("BLOCKLIST_BOOTSTRAP_TENANTS") or "global").split(",")
    if t.strip()
]

# ---------- Brand lookalike gate (digit/homoglyph typos before ML) ----------
BRAND_LOOKALIKE_ENABLED = os.getenv("BRAND_LOOKALIKE_ENABLED", "true").lower() in ("1", "true", "yes")
# Empty → built-in seed. CSV of labels (apex=label.com) or JSON {"google":["google.com"],...}
BRAND_LOOKALIKE_BRANDS = (os.getenv("BRAND_LOOKALIKE_BRANDS") or "").strip()
BRAND_LOOKALIKE_MIN_LABEL_LEN = int(os.getenv("BRAND_LOOKALIKE_MIN_LABEL_LEN", "5"))
BLOCKLIST_PUBSUB_CHANNEL = (os.getenv("BLOCKLIST_PUBSUB_CHANNEL") or "swg:blocklist:events").strip()
BLOCKLIST_PUBSUB_ENABLED = os.getenv("BLOCKLIST_PUBSUB_ENABLED", "true").lower() in ("1", "true", "yes")
BLOCKLIST_POLL_SECONDS = int(os.getenv("BLOCKLIST_POLL_SECONDS", "120"))
BLOCKLIST_LOAD_TIMEOUT_SECONDS = int(os.getenv("BLOCKLIST_LOAD_TIMEOUT_SECONDS", "120"))

# ---------- ML init (startup vs lazy first use) ----------
SENTENCE_MODEL_EAGER = os.getenv("SENTENCE_MODEL_EAGER", "false").lower() in ("1", "true", "yes")
LAZY_MILVUS_INIT = os.getenv("LAZY_MILVUS_INIT", "true").lower() in ("1", "true", "yes")
# W6F LAB1-CONSOLE-SIGNIN-HANG: a request path makes one short Milvus connect; after a failure
# Milvus is skipped while one background task reconnects (1 s, backing off up to the cool-down).
MILVUS_CONNECT_TIMEOUT_SECONDS = max(0.1, float(os.getenv("MILVUS_CONNECT_TIMEOUT_SECONDS", "2")))
MILVUS_BREAKER_COOLDOWN_SECONDS = max(1.0, float(os.getenv("MILVUS_BREAKER_COOLDOWN_SECONDS", "60")))
# Tranco / bulk upload (admin_whitelist + whitelist_manager)
WHITELIST_TRANCO_URL = (os.getenv("WHITELIST_TRANCO_URL") or "https://tranco-list.eu/top-1m.csv.zip").strip()
WHITELIST_TRANCO_MAX_DOMAINS = int(os.getenv("WHITELIST_TRANCO_MAX_DOMAINS", "1000000"))
WHITELIST_TRANCO_MAX_BYTES = int(os.getenv("WHITELIST_TRANCO_MAX_BYTES", str(50 * 1024 * 1024)))
WHITELIST_TRANCO_HTTP_TIMEOUT_SECONDS = float(os.getenv("WHITELIST_TRANCO_HTTP_TIMEOUT_SECONDS", "600"))
WHITELIST_TRANCO_AUTO_REFRESH = os.getenv("WHITELIST_TRANCO_AUTO_REFRESH", "true").lower() in ("1", "true", "yes")
WHITELIST_TRANCO_INTERVAL_SECONDS = int(os.getenv("WHITELIST_TRANCO_INTERVAL_SECONDS", "86400"))
WHITELIST_UPLOAD_MAX_BYTES = int(os.getenv("WHITELIST_UPLOAD_MAX_BYTES", str(32 * 1024 * 1024)))

# ---------- Domain blocklist feed (hosts-style lists, leader-only) ----------
DOMAIN_BLOCKLIST_FEED_ENABLED = os.getenv("DOMAIN_BLOCKLIST_FEED_ENABLED", "true").lower() in ("1", "true", "yes")
DOMAIN_BLOCKLIST_FEED_INTERVAL_SECONDS = int(os.getenv("DOMAIN_BLOCKLIST_FEED_INTERVAL_SECONDS", "86400"))
DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS = int(os.getenv("DOMAIN_BLOCKLIST_FEED_MAX_DOMAINS", "200000"))
DOMAIN_BLOCKLIST_FEED_MAX_BYTES = int(os.getenv("DOMAIN_BLOCKLIST_FEED_MAX_BYTES", str(32 * 1024 * 1024)))
DOMAIN_BLOCKLIST_FEED_SOURCES = {
    "stevenblack": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
}

# ---------- Edge policy snapshots (Wasm / Envoy shared volume) ----------
EDGE_POLICY_ENABLED = os.getenv("EDGE_POLICY_ENABLED", "true").lower() in ("1", "true", "yes")
EDGE_POLICY_SNAPSHOT_SECONDS = int(os.getenv("EDGE_POLICY_SNAPSHOT_SECONDS", "60"))
EDGE_POLICY_DIR = (os.getenv("EDGE_POLICY_DIR") or "/etc/envoy/policy").strip()
EDGE_POLICY_EXACT_MAX = int(os.getenv("EDGE_POLICY_EXACT_MAX", "50000"))
EDGE_POLICY_SNAPSHOT_MAX_DOMAINS = int(os.getenv("EDGE_POLICY_SNAPSHOT_MAX_DOMAINS", "100000"))
EDGE_POLICY_BLOOM_BITS = int(os.getenv("EDGE_POLICY_BLOOM_BITS", "15000000"))
EDGE_POLICY_BLOOM_HASHES = int(os.getenv("EDGE_POLICY_BLOOM_HASHES", "7"))
# Wasm filter: enforce blocks at Envoy; shadow logs only (dev soak). Production defaults: enforce on, shadow off.
EDGE_POLICY_SHADOW = os.getenv("EDGE_POLICY_SHADOW", "false").lower() in ("1", "true", "yes")
EDGE_POLICY_ENFORCE = os.getenv("EDGE_POLICY_ENFORCE", "true").lower() in ("1", "true", "yes")
# After snapshot build, patch Wasm inline bundle into Envoy listener YAML and drain/reload.
EDGE_POLICY_AUTO_PATCH_WASM = os.getenv("EDGE_POLICY_AUTO_PATCH_WASM", "true").lower() in (
    "1",
    "true",
    "yes",
)
# Optional override; default is /app/scripts/runtime/patch-envoy-wasm-plugin-config.sh in the sidecar image.
EDGE_POLICY_PATCH_SCRIPT = (os.getenv("EDGE_POLICY_PATCH_SCRIPT") or "").strip()
# Listener drained on policy change (HTTPS MITM only — never http_listener / :80 proxy).
ENVOY_HTTPS_LISTENER_NAME = (os.getenv("ENVOY_HTTPS_LISTENER_NAME") or "https_listener").strip()

# ---------- ML path tuning ----------
CLASSIFY_FETCH_PAGE_TEXT = os.getenv("CLASSIFY_FETCH_PAGE_TEXT", "true").lower() in ("1", "true", "yes")
CLASSIFY_REDIS_COALESCE = os.getenv("CLASSIFY_REDIS_COALESCE", "true").lower() in ("1", "true", "yes")
CLASSIFY_COALESCE_LOCK_TTL_SECONDS = int(os.getenv("CLASSIFY_COALESCE_LOCK_TTL_SECONDS", "5"))
CLASSIFY_COALESCE_RESULT_TTL_SECONDS = int(os.getenv("CLASSIFY_COALESCE_RESULT_TTL_SECONDS", "5"))
CLASSIFY_COALESCE_WAIT_TIMEOUT_SECONDS = float(os.getenv("CLASSIFY_COALESCE_WAIT_TIMEOUT_SECONDS", "1.5"))
CLASSIFY_COALESCE_POLL_INTERVAL_SECONDS = float(os.getenv("CLASSIFY_COALESCE_POLL_INTERVAL_SECONDS", "0.025"))

# ---------- GPU Distributed Gate ----------
GPU_MAX_CONCURRENT_HEAVY = int(os.getenv("GPU_MAX_CONCURRENT_HEAVY", "8"))
GPU_SLOT_TTL_SECONDS = int(os.getenv("GPU_SLOT_TTL_SECONDS", "15"))

# ---------- Leader Lock ----------
BACKGROUND_LEADER_LOCK_KEY = "swg:sidecar:background_leader"
BACKGROUND_LEADER_LOCK_TTL_SECONDS = 30

# ---------- Connection Configuration ----------
REDIS_PASSWORD = (os.getenv("REDIS_PASSWORD") or "").strip()


def _default_redis_url() -> str:
    if REDIS_PASSWORD:
        from urllib.parse import quote

        return f"redis://:{quote(REDIS_PASSWORD, safe='')}@swg-redis:6379/0"
    return "redis://swg-redis:6379/0"


REDIS_URL = (os.getenv("REDIS_URL") or _default_redis_url()).strip()
# When set, sidecar uses Redis Sentinel instead of REDIS_URL (appliance profile / K8s).
# Example: REDIS_SENTINEL_HOSTS=redis-sentinel-1:26379,redis-sentinel-2:26379,redis-sentinel-3:26379
REDIS_SENTINEL_HOSTS = (os.getenv("REDIS_SENTINEL_HOSTS") or "").strip()
REDIS_SENTINEL_MASTER = (os.getenv("REDIS_SENTINEL_MASTER") or "mymaster").strip() or "mymaster"
# Async Redis client pool size (redis-py). Tune under high /classify concurrency.
REDIS_MAX_CONNECTIONS = int(os.getenv("REDIS_MAX_CONNECTIONS", "200"))
MONGODB_ROOT_USER = (os.getenv("MONGODB_ROOT_USER") or "").strip()
MONGODB_ROOT_PASSWORD = os.getenv("MONGODB_ROOT_PASSWORD") or ""


def _default_mongodb_uri() -> str:
    if MONGODB_ROOT_USER and MONGODB_ROOT_PASSWORD:
        from urllib.parse import quote_plus

        user = quote_plus(MONGODB_ROOT_USER)
        pwd = quote_plus(MONGODB_ROOT_PASSWORD)
        return f"mongodb://{user}:{pwd}@mongodb:27017/?authSource=admin"
    return "mongodb://mongodb:27017"


MONGODB_URI = (os.getenv("MONGODB_URI") or _default_mongodb_uri()).strip()
MILVUS_HOST = os.getenv("MILVUS_HOST", "milvus")
MILVUS_PORT = int(os.getenv("MILVUS_PORT", "19530"))
TRITON_INFER_TIMEOUT_SEC = float(os.getenv("TRITON_INFER_TIMEOUT_SEC", "5.5"))
# Per-worker Triton circuit breaker: after N consecutive timeouts/unavailable errors,
# fail fast (degraded verdict) for OPEN_SECONDS instead of waiting the full timeout per request.
TRITON_BREAKER_FAILURES = max(1, int(os.getenv("TRITON_BREAKER_FAILURES", "5")))
TRITON_BREAKER_OPEN_SECONDS = max(1.0, float(os.getenv("TRITON_BREAKER_OPEN_SECONDS", "15")))

# ---------- Sidecar role (Phase 4 / X4, doc 10 §3) ----------
# classify | control | jobs | all (default empty → all for Community / pytest).
SWG_SIDECAR_ROLE = (os.getenv("SWG_SIDECAR_ROLE") or "").strip().lower()

# ---------- Data-plane listener (plan S1 / P1-05) ----------
# sidecar-a also binds 8001 (DATA :8010 enrol) and 8002 (HAProxy :8443 full pilot).
# On those ports only the Windows agent surface is served (data_plane_guard.py). 0 disables that listener.
SIDECAR_DATA_PLANE_PORT = int(os.getenv("SIDECAR_DATA_PLANE_PORT", "8001") or "0")
# S-2 Option A: HTTP enrol listener vs TLS full-pilot listener (HAProxy :8443 → 8002).
SIDECAR_PILOT_TLS_PORT = int(os.getenv("SIDECAR_PILOT_TLS_PORT", "8002") or "0")
# Default on (W1-E): 8001 serves enrol, health and the desired-state bootstrap only; the rest
# of /pilot/ needs 8002 (:8443) or the valve list. 0/false/no = observe-only break-glass
# (metrics, no 403; docs/decisions/s-2-agent-https-only.md §5.5). Anything else is strict.
def _pilot_http_strict(raw: str) -> bool:
    return (raw or "").strip().lower() not in {"0", "false", "no"}


PILOT_HTTP_STRICT = _pilot_http_strict(
    os.getenv("PILOT_HTTP_STRICT") or os.getenv("PILOT_ENROLL_LISTENER_STRICT") or ""
)
PILOT_HTTP_VALVE_DEVICES = frozenset(
    d.strip() for d in (os.getenv("PILOT_HTTP_VALVE_DEVICES") or "").split(",") if d.strip()
)
DATA_PLANE_ALLOWED_PREFIXES = tuple(
    p.strip()
    for p in (os.getenv("DATA_PLANE_ALLOWED_PREFIXES") or "/pilot/").split(",")
    if p.strip()
)
DATA_PLANE_ALLOWED_PATHS = frozenset({"/health"})
# swg-agent-cli `gateway` reads the published proxy profile with an operator token (superadmin).
# Kept reachable until it moves to a /pilot/ route; every other /admin path is refused.
DATA_PLANE_ALLOWED_EXACT = frozenset({("GET", "/admin/network/client-gateway")})
# C-1 / F-167: the staff browser paths, on the data TLS listener (SIDECAR_PILOT_TLS_PORT, HAProxy
# :8443) only, never on the HTTP enrolment listener (:8010), whatever PILOT_HTTP_STRICT or the
# valve list say (W3-R1 r4 ruling f): the appeal POST, the remote-browser button POST, and the
# Preparing page GET with its status poll (patterns below: the launch id varies). No OPTIONS.
DATA_PLANE_TLS_BROWSER_EXACT = frozenset({("POST", "/appeal"), ("POST", "/appeal/rbi/sessions")})
DATA_PLANE_RBI_LAUNCH_PAGE_PATTERN = r"^/appeal/rbi/launch/[A-Za-z0-9_-]+$"
DATA_PLANE_RBI_LAUNCH_STATUS_PATTERN = r"^/appeal/rbi/launch/[A-Za-z0-9_-]+/status$"
TRITON_URL = os.getenv("TRITON_URL", "http://swg-triton:8000")

# ---------- SIEM (optional webhook; fast path unaffected) ----------
SIEM_WEBHOOK_URL = (os.getenv("SIEM_WEBHOOK_URL") or "").strip()
SIEM_WEBHOOK_MAX_ATTEMPTS = max(1, int(os.getenv("SIEM_WEBHOOK_MAX_ATTEMPTS", "5")))
SIEM_WEBHOOK_BACKOFF_BASE_SEC = float(os.getenv("SIEM_WEBHOOK_BACKOFF_BASE_SEC", "1.0"))
SIEM_WEBHOOK_BACKOFF_CAP_SEC = float(os.getenv("SIEM_WEBHOOK_BACKOFF_CAP_SEC", "60.0"))
SIEM_DELIVERY_QUEUE_SIZE = max(32, int(os.getenv("SIEM_DELIVERY_QUEUE_SIZE", "512")))
SIEM_DELIVERY_WORKERS = max(1, min(16, int(os.getenv("SIEM_DELIVERY_WORKERS", "4"))))
SIEM_QUEUE_PUT_TIMEOUT_SECONDS = float(os.getenv("SIEM_QUEUE_PUT_TIMEOUT_SECONDS", "30"))
# Bounded disk spill when delivery queue/webhook backs up (customer log export).
SIEM_EXPORT_SPILL_PATH = (os.getenv("SIEM_EXPORT_SPILL_PATH") or "/tmp/swg-export-spill.jsonl").strip()
SIEM_EXPORT_SPILL_MAX_BYTES = max(1024 * 1024, int(os.getenv("SIEM_EXPORT_SPILL_MAX_BYTES", str(50 * 1024 * 1024))))
SIEM_EXPORT_SPILL_DRAIN_BATCH = max(1, min(500, int(os.getenv("SIEM_EXPORT_SPILL_DRAIN_BATCH", "50"))))
SIEM_EXPORT_DRAIN_INTERVAL_SEC = float(os.getenv("SIEM_EXPORT_DRAIN_INTERVAL_SEC", "10"))
# Webhook circuit: after it opens, one half-open probe after a jittered backoff that doubles per
# failed probe (base .. cap seconds). Replay of held events is bounded per pass (batches).
SIEM_CIRCUIT_RETRY_BASE_SEC = max(1.0, float(os.getenv("SIEM_CIRCUIT_RETRY_BASE_SEC", "30")))
SIEM_CIRCUIT_RETRY_CAP_SEC = max(SIEM_CIRCUIT_RETRY_BASE_SEC, float(os.getenv("SIEM_CIRCUIT_RETRY_CAP_SEC", "600")))
SIEM_REPLAY_MAX_BATCHES_PER_PASS = max(1, min(1000, int(os.getenv("SIEM_REPLAY_MAX_BATCHES_PER_PASS", "20"))))

# Superadmin script API: generate_jwt is host/CLI only unless explicitly enabled in DEV_MODE.
ALLOW_HTTP_GENERATE_JWT = os.getenv("ALLOW_HTTP_GENERATE_JWT", "false").lower() in ("1", "true", "yes")

# ---------- Envoy SNI bypass (dynamic listeners.yaml; global Redis set swg:sni_bypass) ----------
# Comma-separated admin roots (e.g. http://envoy-a:9901,http://envoy-b:9901). Empty = skip drain POST after YAML write.
ENVOY_ADMIN_URLS = [
    u.strip()
    for u in (os.getenv("ENVOY_ADMIN_URLS") or os.getenv("ENVOY_ADMIN_URL") or "").split(",")
    if u.strip()
]
# When set, rendered listener config is written here (host path or in-container mount, e.g. /etc/envoy/dynamic/listeners.yaml).
LISTENERS_YAML_PATH = (os.getenv("LISTENERS_YAML_PATH") or "").strip()
# Optional static Envoy bootstrap path (port 80 Wasm block); patched when set.
ENVOY_YAML_PATH = (os.getenv("ENVOY_YAML_PATH") or "").strip()

# ---------- User block appeal (HTML form posts to sidecar) ----------
# Client-visible base URL for the appeal form action (e.g. https://swg.example.com or http://localhost:8000).
# When empty, the form uses relative ``/appeal`` (requires Envoy to route that path to the sidecar).
APPEAL_BASE_URL = (os.getenv("APPEAL_BASE_URL") or "").strip().rstrip("/")


def _loopback_or_unspecified_host(host: str) -> bool:
    """True when ``host`` is loopback / unspecified in a spelling a browser keeps off the proxy (F-170)."""
    raw = (host or "").strip().lower().rstrip(".")
    if not raw:
        return False
    if raw in {"localhost", "127.0.0.1", "::1"} or raw.endswith(".localhost"):
        return True
    try:
        import ipaddress

        ip = ipaddress.ip_address(raw.strip("[]"))
        return bool(ip.is_loopback or ip.is_unspecified)
    except ValueError:
        return False


def _usable_data_bypass_host(data_ip: str) -> str:
    raw = (data_ip or "").strip().lower()
    if not raw or _loopback_or_unspecified_host(raw):
        return ""
    try:
        import ipaddress

        ip = ipaddress.ip_address(raw)
        if ip.version != 4 or ip.is_loopback or ip.is_unspecified:
            return ""
    except ValueError:
        return raw  # hostname
    return raw


def _resolve_appeal_bypass_host() -> str:
    """Hostname allowed for Wasm L0 POST /appeal bypass (must match gateway vhost).

    Never the management address (the roles stay apart: appeals come in on the data role): a value
    that names it is passed over, so the filter exempts nothing for it. A loopback bypass is replaced
    with the data address like the appeal base (F-170). The stack start's mirror:
    scripts/appliance/stack-prepare/appeal-base.py bypass_host."""
    from .appeal_base import is_management_host

    data_ip, mgmt_ip = os.getenv("SWG_DATA_IP") or "", os.getenv("SWG_MGMT_IP") or ""
    data_host = _usable_data_bypass_host(data_ip)
    explicit = (os.getenv("APPEAL_BYPASS_HOST") or "").strip().lower()
    if explicit and not is_management_host(explicit, data_ip, mgmt_ip):
        # F-170: a loopback bypass is replaced with the data address (same as a loopback base).
        if _loopback_or_unspecified_host(explicit):
            if data_host:
                return data_host
            # No usable data address yet: keep mirror with stack-prepare (default below).
        else:
            return explicit
    if APPEAL_BASE_URL:
        from urllib.parse import urlparse

        try:
            host = (urlparse(APPEAL_BASE_URL).hostname or "").strip().lower()
        except ValueError:  # a broken bracket: no host (appeal_base_problem says so), not a sidecar that cannot start
            host = ""
        if host and not is_management_host(host, data_ip, mgmt_ip):
            return host
    return "127.0.0.1"


APPEAL_BYPASS_HOST = _resolve_appeal_bypass_host()
# APPEAL_BYPASS_HOST as the admin set it, before the management address is passed over (W2-PF9: a
# setting the appliance ignores is reported by appeal_base_problem).
APPEAL_BYPASS_HOST_SETTING = (os.getenv("APPEAL_BYPASS_HOST") or "").strip().lower()
# Short-lived signed token embedded in block-page HTML (``typ=appeal`` JWT).
APPEAL_TOKEN_TTL_SECONDS = int(os.getenv("APPEAL_TOKEN_TTL_SECONDS", "3600"))
APPEAL_MAX_PER_URL_PER_DAY = int(os.getenv("APPEAL_MAX_PER_URL_PER_DAY", "50"))
# F-122 (part): the same URL from one person at one address, per day; lower than the URL's own
# cap above, so one submitter cannot use up that cap for everyone else.
APPEAL_MAX_PER_SOURCE_URL_PER_DAY = max(1, int(os.getenv("APPEAL_MAX_PER_SOURCE_URL_PER_DAY", "5") or 5))
# Refused POST /appeal per client address and hour (W2-PF9). A refusal no longer takes the 5-minute
# slot, so a flood of refusals has its own limit; generous: a person who reloads and retries never meets it.
APPEAL_MAX_REFUSALS_PER_HOUR = max(1, int(os.getenv("APPEAL_MAX_REFUSALS_PER_HOUR", "60") or 60))

# ---------- Keycloak Admin API (LDAP federation UI; master-realm token) ----------
# Base URL only (e.g. http://keycloak:8080). Empty = LDAP admin routes return 503 until configured.
KEYCLOAK_ADMIN_URL = (os.getenv("KEYCLOAK_ADMIN_URL") or os.getenv("KEYCLOAK_URL") or "").strip().rstrip("/")
KEYCLOAK_ADMIN_USER = (os.getenv("KEYCLOAK_ADMIN_USER") or os.getenv("KEYCLOAK_MASTER_USER") or "admin").strip()
KEYCLOAK_ADMIN_PASSWORD = os.getenv("KEYCLOAK_ADMIN_PASSWORD") or os.getenv("KEYCLOAK_MASTER_PASSWORD") or ""
KEYCLOAK_REALM = (os.getenv("KEYCLOAK_REALM") or "ai-swg").strip()
KEYCLOAK_LDAP_COMPONENT_NAME = (os.getenv("KEYCLOAK_LDAP_COMPONENT_NAME") or "swg-ldap").strip()
# Optional fallback when Keycloak masks bindCredential on read (lab / air-gapped).
LDAP_DIRECTORY_BIND_PASSWORD = (os.getenv("LDAP_DIRECTORY_BIND_PASSWORD") or "").strip()
DIRECTORY_USERS_MAX_PAGE = int(os.getenv("DIRECTORY_USERS_MAX_PAGE", "100"))
DIRECTORY_EMAIL_MASKING = os.getenv("DIRECTORY_EMAIL_MASKING", "true").lower() in ("1", "true", "yes")
DIRECTORY_SYNC_COOLDOWN_SECONDS = int(os.getenv("DIRECTORY_SYNC_COOLDOWN_SECONDS", "900"))
DIRECTORY_DRIFT_CHECK_SECONDS = int(os.getenv("DIRECTORY_DRIFT_CHECK_SECONDS", "900"))
# P5 reconciler: the periodic job applies AD changes (snapshot + access recompile), not only reports
# drift. A cycle that would remove more than DIRECTORY_MASS_REMOVAL_PCT % of users is held for an admin.
DIRECTORY_AUTO_SYNC = os.getenv("DIRECTORY_AUTO_SYNC", "1").lower() in ("1", "true", "yes")
DIRECTORY_MASS_REMOVAL_PCT = max(1, min(100, int(os.getenv("DIRECTORY_MASS_REMOVAL_PCT", "20") or "20")))


def parse_group_policy_max_stale_hours(raw: str | None) -> int:
    """Hours after the last good directory sync before group / person allows stop (blocks stay).

    W8 slice 3 (plan §3.3, E-09). An unreadable value or one below 1 h gives the default 24, never
    "never stale".
    """
    try:
        hours = int(str(raw or "").strip() or "24")
    except ValueError:
        return 24
    return hours if hours >= 1 else 24


GROUP_POLICY_MAX_STALE_HOURS = parse_group_policy_max_stale_hours(os.getenv("GROUP_POLICY_MAX_STALE_HOURS"))
# W11 slice 3 round 4 (CTO RULING W11 S3 ROUND 4 IN-CHAIN FLAG): one paged in-chain read per OU-imported
# group, so its people at every nesting level are covered. Off until lab item L4 measures the DC side; it
# turns on only on the CTO's word. DIRECTORY_IN_CHAIN_BUDGET_SECONDS bounds those reads in one sync: past
# it, the remaining groups (in DN order) use the member walk and count in groups_in_chain_skipped.
DIRECTORY_IN_CHAIN_ALL_GROUPS = (os.getenv("DIRECTORY_IN_CHAIN_ALL_GROUPS") or "0").strip().lower() in ("1", "true", "yes")
_IN_CHAIN_BUDGET_DEFAULT = 30.0


def parse_in_chain_budget_seconds(raw: str | None) -> float:
    """DIRECTORY_IN_CHAIN_BUDGET_SECONDS: a number of seconds in (0, 600]; anything else reads 30."""
    try:
        value = float((raw or "").strip())
    except ValueError:
        return _IN_CHAIN_BUDGET_DEFAULT
    return value if 0 < value <= 600 else _IN_CHAIN_BUDGET_DEFAULT


DIRECTORY_IN_CHAIN_BUDGET_SECONDS = parse_in_chain_budget_seconds(os.getenv("DIRECTORY_IN_CHAIN_BUDGET_SECONDS"))

# ---------- Admin ----------
# Legacy HTTP Basic (emergency break-glass only); disable in production JWT-only setups.
ADMIN_ALLOW_BASIC_AUTH = os.getenv("ADMIN_ALLOW_BASIC_AUTH", "false").lower() == "true"
# Roles granted by HTTP Basic when ADMIN_ALLOW_BASIC_AUTH=true (never include superadmin).
ADMIN_BASIC_AUTH_ROLES = [
    r.strip()
    for r in (os.getenv("ADMIN_BASIC_AUTH_ROLES") or "admin").split(",")
    if r.strip()
]

# Read early so production-aware defaults apply to security flags below.
_ENVIRONMENT_RAW = (os.getenv("ENVIRONMENT") or "").strip().lower()
_IS_PRODUCTION_ENV = _ENVIRONMENT_RAW in ("production", "prod")

# When true, /metrics and /hardware-metrics require admin Bearer (or Basic if enabled).
METRICS_REQUIRE_AUTH = os.getenv(
    "METRICS_REQUIRE_AUTH",
    "true" if _IS_PRODUCTION_ENV else "false",
).lower() in ("1", "true", "yes")

# ---------- Ops scripts (host/repo root; optional in Docker) ----------
# Directory containing repo `scripts/` (e.g. mount host repo at /repo). Empty = script runs disabled in container.
SCRIPTS_ROOT = (os.getenv("SCRIPTS_ROOT") or "").strip()
ADMIN_SCRIPTS_MOCK = os.getenv("ADMIN_SCRIPTS_MOCK", "false").lower() == "true"
# Host path to packaged Windows agent (dist/SWG-Agent-Windows); mount read-only in sidecar for admin download.
SWG_AGENT_WINDOWS_DIR = (os.getenv("SWG_AGENT_WINDOWS_DIR") or "").strip()
SWG_AGENT_LINUX_DIR = (os.getenv("SWG_AGENT_LINUX_DIR") or "").strip()
SWG_AGENT_DARWIN_DIR = (os.getenv("SWG_AGENT_DARWIN_DIR") or "").strip()
BROWSER_PACKAGES_DIR = (os.getenv("BROWSER_PACKAGES_DIR") or "/var/lib/swg/browser-packages").strip()
BROWSER_PACKAGE_MAX_BYTES = int(os.getenv("BROWSER_PACKAGE_MAX_BYTES", str(400 * 1024 * 1024)))

# ---------- JWT & Identity Configuration ----------
DEV_MODE = os.getenv("DEV_MODE", "false").lower() == "true"
# Community / no-weights bring-up: treat Triton /v2/health/live as sufficient for /health.
TRITON_SOFT_HEALTH = os.getenv("TRITON_SOFT_HEALTH", "false").lower() == "true"
SWG_ML_DISABLED = os.getenv("SWG_ML_DISABLED", "").strip().lower() in ("1", "true", "yes")
# HTTPS inspection through the TLS bump (sidecar/app/tls_inspect.py). The appliance
# overlay turns it on; labs without the tls-bump service keep plain CONNECT tunnels.
TLS_INSPECTION_ENABLED = os.getenv("SWG_TLS_INSPECTION", "0").strip().lower() in ("1", "true", "yes")
# Editions without AI (Amastan Lite): what to do with a site the policy does not know.
# allow = let it through and log it; block; rbi_then_allow = remote browser when a
# seat is free, else allow. Anything else falls back to allow.
SWG_NO_AI_UNKNOWN_ACTION = (os.getenv("SWG_NO_AI_UNKNOWN_ACTION") or "allow").strip().lower()
if SWG_NO_AI_UNKNOWN_ACTION not in ("allow", "block", "rbi_then_allow"):
    SWG_NO_AI_UNKNOWN_ACTION = "allow"
# A2b audit / lab: skip Milvus writes on AI block (search still runs). Default off.
MILVUS_INSERTS_DISABLED = os.getenv("MILVUS_INSERTS_DISABLED", "").strip().lower() in ("1", "true", "yes")


def models_ready_status() -> tuple[bool, str]:
    """Weights/Triton ready for classify — independent of process /health."""
    if SWG_ML_DISABLED:
        return False, "SWG_ML_DISABLED"
    if TRITON_SOFT_HEALTH:
        return False, "models_not_loaded"
    return True, "ok"

ADMIN_PASSWORD_HASH_EXPLICIT = bool((os.getenv("ADMIN_PASSWORD_HASH") or "").strip())
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH")
if not ADMIN_PASSWORD_HASH:
    # No built-in default password (N-05): hash > ADMIN_DEV_PASSWORD > random per boot.
    _dev_password = (os.getenv("ADMIN_DEV_PASSWORD") or "").strip()
    if _dev_password:
        ADMIN_PASSWORD_HASH = bcrypt.hashpw(
            _dev_password.encode("utf-8"), bcrypt.gensalt()
        ).decode("utf-8")
        logger.warning("ADMIN_PASSWORD_HASH not set; using ADMIN_DEV_PASSWORD for bootstrap.")
    elif not ADMIN_PASSWORD_HASH:
        _generated_admin_password = secrets.token_urlsafe(16)
        ADMIN_PASSWORD_HASH = bcrypt.hashpw(
            _generated_admin_password.encode("utf-8"), bcrypt.gensalt()
        ).decode("utf-8")
        if DEV_MODE:
            logger.warning(
                "ADMIN_PASSWORD_HASH not set; auto-generated admin password for this boot (DEV_MODE only): %s "
                "Set ADMIN_PASSWORD_HASH before production.",
                _generated_admin_password,
            )
        else:
            logger.warning(
                "ADMIN_PASSWORD_HASH not set; using auto-generated admin credentials. "
                "Set ADMIN_PASSWORD_HASH in production."
            )
        del _generated_admin_password
# Lab/pilot: URLs containing PILOT_DEMO_RBI_MARKER return verdict rbi (grey score) for Grafana demos.
_pilot_demo_rbi_env = os.getenv("PILOT_DEMO_RBI", "").strip().lower()
PILOT_DEMO_RBI = _pilot_demo_rbi_env in ("1", "true", "yes") or (
    not _pilot_demo_rbi_env and DEV_MODE
)
PILOT_DEMO_RBI_MARKER = os.getenv("PILOT_DEMO_RBI_MARKER", "__swg_pilot_demo_rbi__")
# E1: comma-separated host suffixes forced to Goblin RBI (before generic allow). Empty = disabled.
# Example: chatgpt.com,openai.com,claude.ai,slack.com,dropbox.com
_DLP_SAAS_RBI_HOSTS_RAW = (os.getenv("DLP_SAAS_RBI_HOSTS") or "").strip()
DLP_SAAS_RBI_HOSTS = frozenset(
    h.strip().lower().lstrip(".")
    for h in _DLP_SAAS_RBI_HOSTS_RAW.split(",")
    if h.strip()
)
# Body tap: treat Content-Length above this as oversized skip (0 = disable).
DLP_TAP_SKIP_OVERSIZED_BYTES = int(os.getenv("DLP_TAP_SKIP_OVERSIZED_BYTES") or "1048576")
# E2: MinIO evidence object retention days (lifecycle). 0 = no auto-expiry scripted.
DLP_EVIDENCE_RETENTION_DAYS = int(os.getenv("DLP_EVIDENCE_RETENTION_DAYS") or "30")
# W9: optional spool directory for off-path deep extract (empty = disabled).
DLP_ASYNC_QUARANTINE_DIR = (os.getenv("DLP_ASYNC_QUARANTINE_DIR") or "").strip()
# E4 gate: mid-upload ext_proc prevent — must stay 0 until named buyer + A-002 amend.
DLP_BODY_PREVENT_EXT_PROC = os.getenv("DLP_BODY_PREVENT_EXT_PROC", "0").lower() in ("1", "true", "yes")
# E3 gate: claim kernel USB only when minifilter is live + signed.
DLP_ENDPOINT_KERNEL_USB = os.getenv("DLP_ENDPOINT_KERNEL_USB", "0").lower() in ("1", "true", "yes")
# Per-tenant classify rate limit (requests per second, Redis counter). 0 = disabled (dev default).
# Per-tenant classify rate limit (requests per second, Redis counter). 0 = disabled (dev default).
CLASSIFY_RATE_LIMIT_RPS = int(
    os.getenv("CLASSIFY_RATE_LIMIT_RPS", "100" if _IS_PRODUCTION_ENV else "0")
)
# Lab load tests: POST /lab/benchmark/upload echo (disable in customer production).
LAB_BENCHMARK_UPLOAD = os.getenv("LAB_BENCHMARK_UPLOAD", "").lower() in ("1", "true", "yes")
# Mongo classify audit retention (leader traffic janitor deletes requests older than N days).
TRAFFIC_RETENTION_DAYS = int(os.getenv("TRAFFIC_RETENTION_DAYS", "30"))
# W3-S1 F-037: TTL index retention (days). Admin audit trail is never expired.
DLP_EVENTS_RETENTION_DAYS = max(1, int(os.getenv("DLP_EVENTS_RETENTION_DAYS", "365") or "365"))
DLP_CASES_RETENTION_DAYS = max(1, int(os.getenv("DLP_CASES_RETENTION_DAYS", "365") or "365"))
ADMIN_AUTH_LOG_RETENTION_DAYS = max(1, int(os.getenv("ADMIN_AUTH_LOG_RETENTION_DAYS", "365") or "365"))
SIEM_DEAD_LETTER_RETENTION_DAYS = max(1, int(os.getenv("SIEM_DEAD_LETTER_RETENTION_DAYS", "30") or "30"))
APPEALS_RETENTION_DAYS = max(1, int(os.getenv("APPEALS_RETENTION_DAYS", "180") or "180"))
RBI_SESSIONS_RETENTION_DAYS = max(1, int(os.getenv("RBI_SESSIONS_RETENTION_DAYS", "90") or "90"))
# On-appliance Reports artifact dir (CSV/HTML). Audit ZIPs stay under AUDIT_BUNDLE_DIR.
REPORT_ARTIFACT_DIR = (os.getenv("REPORT_ARTIFACT_DIR") or "/data/report-artifacts").strip()
REPORT_TZ = (os.getenv("REPORT_TZ") or os.getenv("TZ") or "UTC").strip() or "UTC"
FF_REPORTS_ENABLED = os.getenv("FF_REPORTS_ENABLED", "true").lower() in ("1", "true", "yes")
# Outbound SMTP for report attachments (lab: mail-processing-sidecar:2525 DebuggingServer).
REPORT_SMTP_HOST = (os.getenv("REPORT_SMTP_HOST") or "").strip()
REPORT_SMTP_PORT = int(os.getenv("REPORT_SMTP_PORT", "587"))
REPORT_SMTP_FROM = (os.getenv("REPORT_SMTP_FROM") or "reports@amastan.local").strip()
REPORT_SMTP_USER = (os.getenv("REPORT_SMTP_USER") or "").strip()
REPORT_SMTP_PASSWORD = os.getenv("REPORT_SMTP_PASSWORD") or ""
REPORT_SMTP_STARTTLS = os.getenv("REPORT_SMTP_STARTTLS", "true").lower() in ("1", "true", "yes")
REPORT_SMTP_SSL = os.getenv("REPORT_SMTP_SSL", "false").lower() in ("1", "true", "yes")
# Redis classify cache TTL (seconds); capped at 3600 in cache_invalidation.get_classify_cache_ttl_seconds.
CLASSIFY_CACHE_TTL_SECONDS = int(os.getenv("CLASSIFY_CACHE_TTL_SECONDS", "3600"))
# Traffic janitor batched delete (H6-21 polish).
TRAFFIC_JANITOR_BATCH_SIZE = int(os.getenv("TRAFFIC_JANITOR_BATCH_SIZE", "1000"))
TRAFFIC_JANITOR_BATCH_PAUSE_SECONDS = float(os.getenv("TRAFFIC_JANITOR_BATCH_PAUSE_SECONDS", "0.1"))
# Rate limits: trust X-Forwarded-For only when the TCP peer is the proxy of the listener it
# reached (http_client_ip.client_ip_for_rate_limit), and only its right-most entry.
# TRUSTED_PROXY_IPS: the Envoy(s) in front of the main listener (Envoy :80 /appeal* routes).
# TRUSTED_TLS_PROXY_IPS: HAProxy in front of the data TLS listener (data :8443 → 8002 /pilot/*
# and :8000 /appeal*; peer decides the hop, not the local port alone — pf15-B).
# The enrolment listener (8001, data :8010) is reached directly: never a forwarded address.
# Off by default (developer runs, tests); every shipped compose layout sets them (W3-R1 r4).
TRUST_PROXY_CLIENT_IP = os.getenv("TRUST_PROXY_CLIENT_IP", "false").lower() in ("1", "true", "yes")
TRUSTED_PROXY_IPS = (os.getenv("TRUSTED_PROXY_IPS") or "").strip()
TRUSTED_TLS_PROXY_IPS = (os.getenv("TRUSTED_TLS_PROXY_IPS") or "").strip()

# ML pipeline back-pressure and deadline (Wasm dispatch_http_call uses 10s; stay under route timeout).
CLASSIFY_ML_MAX_INFLIGHT = max(1, int(os.getenv("CLASSIFY_ML_MAX_INFLIGHT", "32")))
CLASSIFY_SLOT_WAIT_TIMEOUT_SECONDS = float(os.getenv("CLASSIFY_SLOT_WAIT_TIMEOUT_SECONDS", "8"))
CLASSIFY_PIPELINE_TIMEOUT_SECONDS = float(os.getenv("CLASSIFY_PIPELINE_TIMEOUT_SECONDS", "9.5"))
# W6-GREYBAND-DIAG: one deadline for the whole grey-band page fetch (every hop's DNS, connect,
# headers, body and redirect, then text extraction). httpx.Timeout(3.0) still bounds each operation;
# this bounds their sum (4 hops x 2.9 s measured 11.6 s, a trickled body 15 s, a silent resolver 10 s).
# Default leaves the page model its whole TRITON_INFER_TIMEOUT_SEC inside the pipeline:
# 9.5 - 5.5 - 0.5 (edge call, measured p95 30 ms, + margin) = 3.5 s. Past it the page is "could not
# check": the edge score decides, which in the grey band is RBI (rbi_isolation_unavailable when
# RBI is down), never allow. W6-GREYBAND R2: a value above that budget is clamped to it where the
# fetch uses it (classifier_ml.page_fetch_deadline_seconds, logged once); a smaller one is kept.
PAGE_FETCH_TOTAL_SECONDS = float(
    os.getenv(
        "PAGE_FETCH_TOTAL_SECONDS",
        str(max(1.0, CLASSIFY_PIPELINE_TIMEOUT_SECONDS - TRITON_INFER_TIMEOUT_SEC - 0.5)),
    )
)

# When true, POST /classify emits one JSON line per request on stdout (docker logs); see classifier timing payload.
LOG_CLASSIFY_TIMING = os.getenv("LOG_CLASSIFY_TIMING", "").lower() in ("1", "true", "yes")
# Degraded paths (Redis circuit open, Triton timeout/unavailable, classify errors): block (default) vs allow.
# Wasm filter still fail-opens on sidecar timeout/parse errors unless rebuilt with stricter policy.
# Fail-closed by default in every ENVIRONMENT (N-06); set FAIL_OPEN=true explicitly to allow on degrade.
FAIL_OPEN = os.getenv("FAIL_OPEN", "false").lower() in ("1", "true", "yes")
# Per-channel fail-open overrides (email defaults fail-closed for security).
EMAIL_FAIL_OPEN = os.getenv("EMAIL_FAIL_OPEN", "false").lower() in ("1", "true", "yes")
API_FAIL_OPEN = os.getenv("API_FAIL_OPEN", "false").lower() in ("1", "true", "yes")
# Wasm L0 sidecar callback degradation (independent of sidecar FAIL_OPEN).
WASM_FAIL_OPEN = os.getenv("WASM_FAIL_OPEN", "false").lower() in ("1", "true", "yes")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "RS256")
# PEM paths for local service JWTs. Key type is inferred (RS256 for RSA PEM, ES256 for EC P-256 PEM).
JWT_PUBLIC_KEY_PATH = os.getenv("JWT_PUBLIC_KEY_PATH", "config/jwt/public.pem")
JWT_PRIVATE_KEY_PATH = os.getenv("JWT_PRIVATE_KEY_PATH", "config/jwt/private.pem")
# F-116: appliance box private key on disk (0600), migrated once out of Mongo.
# Absolute path on the sidecar persistent volume ``backup_data`` → ``/var/lib/swg-backups``
# (shared by sidecar-a/b in docker-compose.yml and lab-appliance). Never a CWD-relative path.
BOX_PRIVATE_KEY_PATH = (
    os.getenv("BOX_PRIVATE_KEY_PATH") or "/var/lib/swg-backups/box-private.pem"
).strip()
# Audience separation (B7): admin console tokens must not work on /classify and vice versa.
JWT_AUDIENCE_ADMIN = (os.getenv("JWT_AUDIENCE_ADMIN") or "swg-admin-api").strip()
JWT_AUDIENCE_CLASSIFY = (os.getenv("JWT_AUDIENCE_CLASSIFY") or "swg-classify").strip()
JWT_AUDIENCE_PILOT = (os.getenv("JWT_AUDIENCE_PILOT") or "swg-pilot-device").strip()
JWT_AUDIENCE_APPEAL = (os.getenv("JWT_AUDIENCE_APPEAL") or "swg-appeal").strip()
JWT_ISSUER = (os.getenv("JWT_ISSUER") or "swg-sidecar").strip()
JWT_REQUIRE_AUDIENCE = os.getenv("JWT_REQUIRE_AUDIENCE", "true").lower() in ("1", "true", "yes")
LOGIN_ACCESS_TOKEN_TTL_SECONDS = int(os.getenv("LOGIN_ACCESS_TOKEN_TTL_SECONDS", "28800"))
# Wasm → sidecar classify JWT. Short-lived; minted at snapshot write, never committed.
CLASSIFY_SERVICE_TOKEN_TTL_SECONDS = int(os.getenv("CLASSIFY_SERVICE_TOKEN_TTL_SECONDS", "900"))
CLASSIFY_SERVICE_TOKEN_REFRESH_SKEW_SECONDS = int(
    os.getenv("CLASSIFY_SERVICE_TOKEN_REFRESH_SKEW_SECONDS", "60")
)
PILOT_DEFAULT_GATEWAY_HOST = (
    os.getenv("PILOT_DEFAULT_GATEWAY_HOST") or os.getenv("SWG_DATA_IP") or ""
).strip()
# Management console address (Admin UI). Empty when unset — do not invent a lab octet.
SWG_MGMT_IP = (os.getenv("SWG_MGMT_IP") or "").strip()
# Data-plane address (proxy / enroll / :8443). Empty when unset — do not invent a lab octet.
SWG_DATA_IP = (os.getenv("SWG_DATA_IP") or "").strip()
PILOT_DEFAULT_HTTP_PORT = int(os.getenv("PILOT_DEFAULT_HTTP_PORT", "80") or 80)
PILOT_DEFAULT_HTTPS_PORT = int(os.getenv("PILOT_DEFAULT_HTTPS_PORT", "443") or 443)
# Soft anti-bypass: agent applies Windows Firewall (80/443→appliance, DNS/53→approved).
# Default off so lab/GPO pilots are unchanged until operators opt in.
_pilot_fw = (os.getenv("PILOT_FIREWALL_LOCK") or "0").strip().lower()
PILOT_FIREWALL_LOCK = _pilot_fw in ("1", "true", "yes", "on")
PILOT_FIREWALL_APPROVED_DNS = [
    x.strip()
    for x in (os.getenv("PILOT_FIREWALL_APPROVED_DNS") or "").split(",")
    if x.strip()
]
# Agent /pilot base URL. Empty = do not retarget enrolled agents. Never a request Host.
PILOT_CONTROL_PLANE_URL = (os.getenv("PILOT_CONTROL_PLANE_URL") or "").strip().rstrip("/")
# Comma-separated; SWG_MGMT_IP is merged at validate time when set.
PILOT_FORBIDDEN_CONTROL_PLANE_HOSTS = (os.getenv("PILOT_FORBIDDEN_CONTROL_PLANE_HOSTS") or "").strip()
PILOT_FORBIDDEN_CONTROL_PLANE_PORTS = (os.getenv("PILOT_FORBIDDEN_CONTROL_PLANE_PORTS") or "8080").strip()
PILOT_DEVICE_TOKEN_TTL_SECONDS = int(os.getenv("PILOT_DEVICE_TOKEN_TTL_SECONDS", str(86400 * 30)))
PILOT_TOKEN_GEN_GRACE_SECONDS = int(os.getenv("PILOT_TOKEN_GEN_GRACE_SECONDS", "600"))
PILOT_ENROLL_RATE_LIMIT_PER_HOUR = int(os.getenv("PILOT_ENROLL_RATE_LIMIT_PER_HOUR", "10"))
# W7 AS-1: endpoint activity sensor install flag (design §3.8 switch 1). Set at install; the console
# cannot override it. Off (default): the desired state always says off and the box switch cannot go on.
AMASTAN_ACTIVITY_SENSOR_ALLOWED = (os.getenv("AMASTAN_ACTIVITY_SENSOR_ALLOWED") or "0").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)
# Must match gunicorn ``-w`` / compose ``GUNICORN_WORKERS`` (F-151 Redis-down share).
GUNICORN_WORKERS = max(
    1, int(os.getenv("GUNICORN_WORKERS") or os.getenv("WEB_CONCURRENCY") or "1")
)
PILOT_STALE_HEARTBEAT_DAYS = int(os.getenv("PILOT_STALE_HEARTBEAT_DAYS", "30"))
PILOT_UNREACHABLE_SECONDS = int(os.getenv("PILOT_UNREACHABLE_SECONDS", "900"))

# BFF admin session (R12): HttpOnly cookie → Redis → JWT (never exposed to browser JS).
ADMIN_SESSION_COOKIE = os.getenv("ADMIN_SESSION_COOKIE", "true").lower() in ("1", "true", "yes")
ADMIN_SESSION_COOKIE_NAME = os.getenv("ADMIN_SESSION_COOKIE_NAME", "swg_admin_session")
ADMIN_SESSION_COOKIE_PATH = os.getenv("ADMIN_SESSION_COOKIE_PATH", "/")
ADMIN_SESSION_TTL_SECONDS = int(
    os.getenv("ADMIN_SESSION_TTL_SECONDS", str(LOGIN_ACCESS_TOKEN_TTL_SECONDS))
)
# Absolute session lifetime (F-034): no console session, refreshed or not, lives longer.
ADMIN_SESSION_MAX_AGE_SECONDS = int(os.getenv("ADMIN_SESSION_MAX_AGE_SECONDS", "43200"))
# F-016 two-step sign-in (Q2): default off on upgrade until a superadmin enables it.
# New installs: Setup writes ADMIN_TWO_STEP_SIGNIN=1 into the stack .env it creates
# (appliance-cli stackenv.NewInstallDefaultKeys). console_security seeds once from
# this value and never re-reads it to flip an upgrade. There is no other product switch
# that skips the second step, the sign-in throttle, or the password policy (Rule 9).
ADMIN_TWO_STEP_SIGNIN = os.getenv("ADMIN_TWO_STEP_SIGNIN", "0").strip().lower() in ("1", "true", "yes")
# Temporary password after an admin reset: default 24 h, configurable down; hard cap 72 h.
_tmp_ttl = int(os.getenv("ADMIN_TEMP_PASSWORD_TTL_HOURS", "24") or "24")
ADMIN_TEMP_PASSWORD_TTL_HOURS = max(1, min(72, _tmp_ttl))
# First TOTP enrolment must complete within this window after create / reset (default 72 h).
_enroll_deadline = int(os.getenv("ADMIN_TOTP_ENROLL_DEADLINE_HOURS", "72") or "72")
ADMIN_TOTP_ENROLL_DEADLINE_HOURS = max(1, min(168, _enroll_deadline))
# Admin UI nginx (compose service names, resolved on Docker DNS) that may supply the browser
# address in X-Forwarded-For for the sign-in throttles (F-094). Empty: use the TCP peer.
ADMIN_UI_PROXY_HOSTS = os.getenv("ADMIN_UI_PROXY_HOSTS", "admin-ui,swg-admin-ui").strip()
# W6F LAB1-CONSOLE-SIGNIN-HANG: console sign-in work (bcrypt, the Admin UI peer lookup, token
# signing) runs on its own small pool, never queued behind classify work in the default pool.
# Past the timeout the sign-in answers 503 "busy" instead of hanging.
CONSOLE_AUTH_THREADS = max(1, min(8, int(os.getenv("CONSOLE_AUTH_THREADS", "4"))))
CONSOLE_AUTH_TIMEOUT_SECONDS = max(0.1, float(os.getenv("CONSOLE_AUTH_TIMEOUT_SECONDS", "10")))
# Secure cookies require HTTPS; disabled automatically in DEV_MODE unless overridden.
_admin_cookie_secure = os.getenv("ADMIN_SESSION_COOKIE_SECURE", "").strip().lower()
if _admin_cookie_secure in ("1", "true", "yes"):
    ADMIN_SESSION_COOKIE_SECURE = True
elif _admin_cookie_secure in ("0", "false", "no"):
    ADMIN_SESSION_COOKIE_SECURE = False
else:
    ADMIN_SESSION_COOKIE_SECURE = not DEV_MODE
# OIDC / JWKS path remains RS256-only; local classify/admin tokens may use RS256 or ES256 per PEM.
# Used only by consumers still on symmetric algorithms; RS256/ES256 verify with JWT_PUBLIC_KEY_PATH.
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY") or ""
OIDC_ISSUER_URL = (os.getenv("OIDC_ISSUER_URL") or "http://keycloak:8080/realms/ai-swg").rstrip("/")
OIDC_CLIENT_ID = os.getenv("OIDC_CLIENT_ID", "admin-ui")
OIDC_JWKS_URL = (os.getenv("OIDC_JWKS_URL") or f"{OIDC_ISSUER_URL}/protocol/openid-connect/certs").strip()
# Token endpoint for the server-side SSO re-check (refresh grant, public client). Default: next to
# the JWKS URL (Keycloak's internal address), not the browser-facing issuer.
OIDC_TOKEN_URL = (
    os.getenv("OIDC_TOKEN_URL")
    or (
        OIDC_JWKS_URL[: -len("/certs")] + "/token"
        if OIDC_JWKS_URL.endswith("/certs")
        else f"{OIDC_ISSUER_URL}/protocol/openid-connect/token"
    )
).strip()
# W2-E review P2-3: an SSO console session is re-checked with the IdP (refresh grant) on the first
# request after this many seconds; refused, demoted or unreachable takes effect then.
# Bounded to 30..300 s: a setting cannot stretch the window in which a signed-out or demoted
# operator keeps the console beyond 5 minutes, nor make every request call the IdP.
try:
    _admin_sso_recheck_raw = int(os.getenv("ADMIN_SSO_RECHECK_SECONDS", "300"))
except ValueError:
    _admin_sso_recheck_raw = 300
ADMIN_SSO_RECHECK_SECONDS = max(30, min(300, _admin_sso_recheck_raw))


# W9-4 (Q2): a console session opened through the company identity provider (broker) ends at this
# age, with a Keycloak logout; the exchange refuses brokered tokens whose auth_time is older.
# Default 1 h, never under 5 min nor over 8 h; an unreadable value is the default.
def parse_sso_broker_max_age(raw: str | None) -> int:
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return 3600
    return max(300, min(28800, value))


ADMIN_SSO_BROKER_MAX_AGE_SECONDS = parse_sso_broker_max_age(os.getenv("ADMIN_SSO_BROKER_MAX_AGE_SECONDS"))

# W2-L: host switch for the identity stack (Keycloak). On only when exactly "1"
# after trimming whitespace; everything else is off (true/yes/on included).
def parse_sso_enabled(raw: str | None) -> tuple[bool, bool]:
    """(on, unknown) for a raw SWG_SSO_ENABLED value: on only for exactly "1" after trimming;
    unknown when it is neither empty, "0" nor "1" (and then it is off)."""
    value = (raw or "").strip()
    return value == "1", value not in ("", "0", "1")


SWG_SSO_ENABLED, SWG_SSO_UNKNOWN = parse_sso_enabled(os.getenv("SWG_SSO_ENABLED"))

# W5-SSO slice (a): IdP Kerberos keytab custody (mgmt plane). Gateway keytab is step (b).
SWG_KERBEROS_DIR = (os.getenv("SWG_KERBEROS_DIR") or "/var/lib/amastan/kerberos").strip() or "/var/lib/amastan/kerberos"
SWG_KERBEROS_IDP_KEYTAB_PATH = (
    os.getenv("SWG_KERBEROS_IDP_KEYTAB_PATH") or f"{SWG_KERBEROS_DIR.rstrip('/')}/idp.keytab"
).strip()
SWG_KERBEROS_KEYTAB_CONTAINER_PATH = (
    os.getenv("SWG_KERBEROS_KEYTAB_CONTAINER_PATH") or "/opt/keycloak/conf/kerberos/idp.keytab"
).strip() or "/opt/keycloak/conf/kerberos/idp.keytab"
# Dedicated keytab group G (never world-readable, never gid 0). Sidecar owner 10005 + Keycloak
# group_add share this gid so idp.keytab can be 0640. Default 10006 — unused by any image/host
# user the repo creates (10001–10005, 10010 are taken; verified in w5-sso report).
SWG_KERBEROS_GID = int((os.getenv("SWG_KERBEROS_GID") or "10006").strip() or "10006")
# Console origin registered on the admin-ui OIDC client (keycloak_configure_ai_swg).
# SPNEGO probe uses client_id=OIDC_CLIENT_ID (admin-ui) and redirect_uri={origin}/callback.
ADMIN_UI_ORIGIN = (os.getenv("ADMIN_UI_ORIGIN") or "").strip().rstrip("/")


# Backup archives (superadmin); created under this directory on the sidecar host.
BACKUP_DIRECTORY = (os.getenv("BACKUP_DIRECTORY") or "/var/lib/swg-backups").strip() or "/var/lib/swg-backups"

# Appliance / host network (VNA mode): read-only host NIC via privileged host agent socket.
SWG_APPLIANCE_MODE = os.getenv("SWG_APPLIANCE_MODE", "0").lower() in ("1", "true", "yes")
# Two separate questions (one flag answered both until proof33, and switched the agent off):
# SWG_HOST_AGENT_PRESENT: is there a host agent on SWG_HOST_AGENT_SOCKET? Disk usage, Use new
#   disk space and the health row are gated on it. Built images run the R1 agent
#   (amastan-agent.service, /run/amastan-agent); 0 only where no agent is installed.
# SWG_HOST_AGENT_NETWORK: does that agent own the network (FACTORY -> CONFIGURED, /v1/network/*)?
#   Lab: the Python host-agent does (1). Built images: Setup on the console owns the network and
#   starts the stack only after applying it; the R1 agent has no network API
#   (compose/community/appliance-services.yml sets 0). With 0 the setup gate never asks the
#   agent, so a missing or down agent can never read as "setup required" and refuse every
#   website (rc13).
SWG_HOST_AGENT_PRESENT = os.getenv("SWG_HOST_AGENT_PRESENT", "1").lower() in ("1", "true", "yes")
SWG_HOST_AGENT_NETWORK = os.getenv("SWG_HOST_AGENT_NETWORK", "1").lower() in ("1", "true", "yes")
SWG_HOST_AGENT_SOCKET = os.getenv("SWG_HOST_AGENT_SOCKET", "/run/ai-swg/host-agent.sock")
# Shared secret for privileged host-agent UDS (empty = auth disabled for local dev).
SWG_HOST_AGENT_TOKEN = (os.getenv("SWG_HOST_AGENT_TOKEN") or "").strip()
# R1 (amastan-agent): the token is a root-only file next to the socket, new each
# boot; read per request so an agent restart never leaves the sidecar stale.
SWG_HOST_AGENT_TOKEN_FILE = (os.getenv("SWG_HOST_AGENT_TOKEN_FILE") or "").strip()
SWG_APPLIANCE_SETUP_GATE = os.getenv("SWG_APPLIANCE_SETUP_GATE", "1").lower() in ("1", "true", "yes")
# When host-agent UDS is down, treat appliance as not configured (fail closed).
SWG_APPLIANCE_SETUP_GATE_STRICT = os.getenv("SWG_APPLIANCE_SETUP_GATE_STRICT", "1").lower() in ("1", "true", "yes")

# Phase E self-test (doc 24 §7): host writes last.json; sidecar reads ro and may request a run.
SELFTEST_LAST_JSON = (
    os.getenv("SELFTEST_LAST_JSON", "/var/lib/amastan/selftest/last.json").strip()
    or "/var/lib/amastan/selftest/last.json"
)
SELFTEST_REQUEST_PATH = (
    os.getenv("SELFTEST_REQUEST_PATH", "/run/ai-swg/selftest.request").strip()
    or "/run/ai-swg/selftest.request"
)
SELFTEST_NOTIFY_INTERVAL_SECONDS = max(
    30, int(os.getenv("SELFTEST_NOTIFY_INTERVAL_SECONDS", "120") or 120)
)

# Centralized logs (Loki); BFF never forwards raw LogQL from clients.
LOKI_URL = (os.getenv("LOKI_URL") or "http://loki:3100").rstrip("/")
# Comma-separated Docker container names allowed in Logs API (must match Promtail `container` label).
# Includes single-replica compose names (docker-compose.yml) and HA names (docker-compose.ha.yml).
# HA stack (`docker-compose.ha.yml`) container names + optional single-replica aliases used in root compose.
# Placeholders `all` / `sidecar` are intentionally absent — the Logs UI must send a real label.
_LOG_ALLOWLIST_DEFAULT = (
    "swg-haproxy,swg-envoy-a,swg-envoy-b,swg-envoy,"
    "swg-sidecar-a,swg-sidecar-b,swg-sidecar-c,swg-sidecar-d,swg-sidecar,"
    "swg-redis,swg-redis-replica,swg-redis-sentinel,"
    "swg-mongo,swg-mongo-rs-1,swg-mongo-rs-2,"
    "swg-triton,milvus-standalone,milvus-etcd,milvus-minio,swg-keycloak,swg-prometheus,swg-loki,swg-grafana,"
    "swg-promtail,swg-tempo,swg-otel-collector,swg-goblin-hop,swg-cert-rotator,swg-alertmanager,swg-cadvisor,"
    "swg-dlp-worker,swg-dlp-engine,"
    # Lab appliance overlay services (ai.swg.logs label in docker-compose.lab-appliance.yml)
    "swg-admin-ui,swg-blocky,swg-clamav,swg-opa,swg-pomerium,swg-ztna-demo-app,swg-goblin-ui-relay,"
    "swg-node-exporter,swg-alert-webhook-sink,mail-processing-sidecar,swg-email-ingester"
)
LOG_SERVICE_ALLOWLIST = frozenset(
    x.strip()
    for x in (os.getenv("LOG_SERVICE_ALLOWLIST") or _LOG_ALLOWLIST_DEFAULT).split(",")
    if x.strip()
)
# Legacy flags (kept for env compatibility). ``/api/logs/services`` does **not** call Loki; picker = allowlist only.
LOG_DISCOVERY_ENABLED = os.getenv("LOG_DISCOVERY_ENABLED", "true").lower() == "true"
LOG_DISCOVERY_LOOKBACK_DAYS = int(os.getenv("LOG_DISCOVERY_LOOKBACK_DAYS", "7"))
_LOG_DISCOVERY_IGNORE_PREFIXES_DEFAULT = "adminlegacy.io_,adminlegacy.lo_"
LOG_DISCOVERY_IGNORE_PREFIXES = tuple(
    p.strip()
    for p in (os.getenv("LOG_DISCOVERY_IGNORE_PREFIXES") or _LOG_DISCOVERY_IGNORE_PREFIXES_DEFAULT).split(",")
    if p.strip()
)

ENVIRONMENT = _ENVIRONMENT_RAW

# ---------- Enterprise Licensing (V2 open-core boundary) ----------
SWG_LICENSE_PUBLIC_KEY_PATH = os.getenv(
    "SWG_LICENSE_PUBLIC_KEY_PATH",
    "/etc/swg/license/vendor_ed25519.pub",
)
SWG_LICENSE_ENFORCE = os.getenv("SWG_LICENSE_ENFORCE", "true").lower() in ("1", "true", "yes")
# When true, POST /classify requires a valid base license (ACTIVE/GRACE). Lab default: off.
SWG_LICENSE_ENFORCE_DATA_PLANE = os.getenv("SWG_LICENSE_ENFORCE_DATA_PLANE", "0").lower() in (
    "1",
    "true",
    "yes",
)
SWG_LICENSE_KEY = (os.getenv("SWG_LICENSE_KEY") or "").strip()
# Parsed to bool: the raw string "false" is truthy, which made compose's explicit
# SWG_LICENSE_AUTO_ACTIVATE=false switch auto-activation ON and stopped ENVIRONMENT=production boxes
# at the guard below.
SWG_LICENSE_AUTO_ACTIVATE = os.getenv(
    "SWG_LICENSE_AUTO_ACTIVATE",
    "false" if _IS_PRODUCTION_ENV else ("true" if DEV_MODE else "false"),
).strip().lower() in ("1", "true", "yes")
# Appliance editions: activate the vendor-signed SWG_LICENSE_KEY shipped in the image at
# startup. Unlike SWG_LICENSE_AUTO_ACTIVATE (which may self-mint in DEV_MODE and is
# refused in production), this only activates a token whose signature verifies, so it is
# allowed in production. rc15: Community set AUTO_ACTIVATE and the sidecar refused to start.
SWG_LICENSE_ACTIVATE_SHIPPED = (os.getenv("SWG_LICENSE_ACTIVATE_SHIPPED") or "").strip().lower() in ("1", "true", "yes")
# Sealed / customer images: refuse lab kids and unbound deployment_ids (founder pack S5 / L3).
SWG_SEALED_IMAGE = os.getenv("SWG_SEALED_IMAGE", "").lower() in ("1", "true", "yes")
# Appliance id Setup created on the host (/var/lib/amastan/identity/appliance_id,
# appliance-cli internal/identity), passed in the stack .env. The licence
# identity adopts it as deployment_id when first created, so the id a vendor
# break-glass bundle names is the licence deployment_id.
SWG_APPLIANCE_ID = (os.getenv("SWG_APPLIANCE_ID") or "").strip()
# Optional directory of ``{kid}.pub`` files next to the default vendor pub (keyring).
SWG_LICENSE_KEYRING_DIR = (os.getenv("SWG_LICENSE_KEYRING_DIR") or "").strip()
# Default post-expiry grace when the token omits grace_until (30 days → Community).
SWG_LICENSE_DEFAULT_GRACE_DAYS = max(0, int(os.getenv("SWG_LICENSE_DEFAULT_GRACE_DAYS", "30") or "30"))
# Phase 4 / X5: update-shipped revocation list (jti primary; optional lic_id hard-kill).
SWG_LICENSE_REVOKED_PATH = (
    os.getenv("SWG_LICENSE_REVOKED_PATH") or "/config/license/revoked.json"
).strip()
# Refuse ACTIVE when wall clock is this many seconds behind the Redis high-water mark.
SWG_LICENSE_CLOCK_SKEW_SECONDS = max(0, int(os.getenv("SWG_LICENSE_CLOCK_SKEW_SECONDS", "300") or "300"))
# W3-S1 F-036: durable licence token on the sidecar data volume (Redis is a cache of this file).
# W3-R2 F-350: strip whitespace at load (store._active_path also strips at use).
SWG_LICENSE_ACTIVE_PATH = (
    os.getenv("SWG_LICENSE_ACTIVE_PATH") or "/data/license/active.token"
).strip()
# Root of the sidecar data volume; durable licence file must stay under this path.
SWG_DATA_ROOT = (os.getenv("SWG_DATA_ROOT") or "/data").strip() or "/data"
# Capacity pack overlay (Community Lite → 25-seat bootstrap defaults).
SWG_SKU = (os.getenv("SWG_SKU") or "community-lite").strip().lower()
SWG_PACK_TYPE = (os.getenv("SWG_PACK_TYPE") or "").strip().lower()
_COMMUNITY_SKUS = frozenset({"sku-25", "community-lite", "community-standard", "oss"})
_SWG_PACK_COMMUNITY = frozenset({"oss", "community_lite", "community_standard"})
SWG_MAX_USERS = int(
    os.getenv(
        "SWG_MAX_USERS",
        "25"
        if SWG_SKU in _COMMUNITY_SKUS or SWG_PACK_TYPE in _SWG_PACK_COMMUNITY
        else "100",
    )
)

# ---------- Shadow IT analytics (V2) ----------
SHADOW_IT_ENABLED = os.getenv("SHADOW_IT_ENABLED", "true").lower() in ("1", "true", "yes")
SHADOW_IT_INTERVAL_SECONDS = int(os.getenv("SHADOW_IT_INTERVAL_SECONDS", "3600"))
SHADOW_IT_ANALYSIS_HOURS = int(os.getenv("SHADOW_IT_ANALYSIS_HOURS", "24"))

# ---------- DLP streaming scanner (V3) ----------
DLP_ENABLED = os.getenv("DLP_ENABLED", "true").lower() in ("1", "true", "yes")
# When true, sidecar skips in-process tap/job consumers (Phase A external dlp-worker).
DLP_WORKER_EXTERNAL = os.getenv("DLP_WORKER_EXTERNAL", "").lower() in ("1", "true", "yes")
# /ready on dlp-worker fails when tap stream XLEN exceeds this (backpressure / dead consumer).
DLP_TAP_READY_MAX_XLEN = int(os.getenv("DLP_TAP_READY_MAX_XLEN", "40000"))
DLP_SYNC_MAX_BYTES = int(os.getenv("DLP_SYNC_MAX_BYTES", str(2 * 1024 * 1024)))

DLP_CHUNK_SIZE = int(os.getenv("DLP_CHUNK_SIZE", str(64 * 1024)))
DLP_OVERLAP_SIZE = int(os.getenv("DLP_OVERLAP_SIZE", "4096"))
DLP_SPOOL_TTL_SECONDS = int(os.getenv("DLP_SPOOL_TTL_SECONDS", "3600"))
DLP_JOBS_STREAM_NAME = os.getenv("DLP_JOBS_STREAM_NAME", "swg:dlp:jobs")
DLP_JOBS_CONSUMER_GROUP = os.getenv("DLP_JOBS_CONSUMER_GROUP", "dlp_workers")
DLP_JOBS_CONSUMER_NAME = os.getenv("DLP_JOBS_CONSUMER_NAME", f"dlp-worker-{os.getpid()}")
DLP_JOBS_DLQ_STREAM_NAME = os.getenv("DLP_JOBS_DLQ_STREAM_NAME", "swg:dlp:jobs:dlq")
DLP_JOBS_STREAM_MAXLEN = int(os.getenv("DLP_JOBS_STREAM_MAXLEN", "10000"))
DLP_JOBS_RETRY_HASH = os.getenv("DLP_JOBS_RETRY_HASH", "swg:dlp:jobs:retry")
DLP_JOB_TIMEOUT_SEC = int(os.getenv("DLP_JOB_TIMEOUT_SEC", "120"))
DLP_WORKER_CONCURRENCY = int(os.getenv("DLP_WORKER_CONCURRENCY", "4"))
DLP_CUSTOM_RULES_CACHE_TTL = int(os.getenv("DLP_CUSTOM_RULES_CACHE_TTL", "60"))
# Wasm upload body tap via Redis stream (Phase 9 — scan off hot path).
DLP_TAP_REDIS_STREAM = os.getenv("DLP_TAP_REDIS_STREAM", "").lower() in ("1", "true", "yes")
WASM_UPLOAD_BODY_TAP = (
    os.getenv("WASM_UPLOAD_BODY_TAP", "").lower() in ("1", "true", "yes")
    or DLP_TAP_REDIS_STREAM
)
WASM_UPLOAD_VERIFY_KILL = os.getenv("WASM_UPLOAD_VERIFY_KILL", "true").lower() in ("1", "true", "yes")
WASM_UPLOAD_TAP_ONE_IN_N = int(os.getenv("WASM_UPLOAD_TAP_ONE_IN_N", "10"))
WASM_VERDICT_CACHE_TTL_MS = int(os.getenv("WASM_VERDICT_CACHE_TTL_MS", "600000"))
DLP_TAP_STREAM_NAME = os.getenv("DLP_TAP_STREAM_NAME", "swg:dlp:tap:chunks")
DLP_TAP_CONSUMER_GROUP = os.getenv("DLP_TAP_CONSUMER_GROUP", "dlp_tap_workers")
# Fixed name so a new leader reclaims the same PEL; override only for multi-consumer tests.
DLP_TAP_CONSUMER_NAME = os.getenv("DLP_TAP_CONSUMER_NAME", "dlp-tap-leader")
DLP_TAP_STREAM_MAXLEN = int(os.getenv("DLP_TAP_STREAM_MAXLEN", "50000"))
DLP_TAP_DLQ_STREAM_NAME = os.getenv("DLP_TAP_DLQ_STREAM_NAME", "swg:dlp:tap:chunks:dlq")
DLP_TAP_RETRY_HASH = os.getenv("DLP_TAP_RETRY_HASH", "swg:dlp:tap:chunks:retry")
DLP_TAP_MAX_RETRIES = int(os.getenv("DLP_TAP_MAX_RETRIES", "3"))
DLP_TAP_BLOCK_MS = int(os.getenv("DLP_TAP_BLOCK_MS", "2000"))
DLP_TAP_BATCH_SIZE = int(os.getenv("DLP_TAP_BATCH_SIZE", "32"))
# Reclaim pending entries idle longer than this (ms) on worker startup (XAUTOCLAIM).
DLP_TAP_RECLAIM_MIN_IDLE_MS = int(os.getenv("DLP_TAP_RECLAIM_MIN_IDLE_MS", "60000"))
# Idempotent processing keys (lock = efficiency; done/claim = correctness on reclaim).
DLP_TAP_DONE_PREFIX = os.getenv("DLP_TAP_DONE_PREFIX", "swg:dlp:tap:done:")
DLP_TAP_CLAIM_PREFIX = os.getenv("DLP_TAP_CLAIM_PREFIX", "swg:dlp:tap:claim:")
DLP_TAP_DONE_TTL_SECONDS = int(os.getenv("DLP_TAP_DONE_TTL_SECONDS", "86400"))
DLP_TAP_CLAIM_TTL_SECONDS = int(os.getenv("DLP_TAP_CLAIM_TTL_SECONDS", "600"))


def should_start_inprocess_dlp_job_worker() -> bool:
    """True when this process should run ``dlp_worker`` (not externalized)."""
    return DLP_ENABLED and not DLP_WORKER_EXTERNAL


def should_start_inprocess_dlp_tap_worker() -> bool:
    """True when this process should run ``dlp_tap_stream_worker``."""
    return DLP_ENABLED and DLP_TAP_REDIS_STREAM and not DLP_WORKER_EXTERNAL


# ---------- Phase B dlp-engine (compose-internal; classify hold) ----------
# Empty URL = feature off (sidecar keeps local decide/scan). Never LAN-publish engine.
DLP_ENGINE_URL = (os.getenv("DLP_ENGINE_URL") or "").strip()
DLP_ENGINE_INTERNAL_TOKEN = (os.getenv("DLP_ENGINE_INTERNAL_TOKEN") or "").strip()
AI_GUARD_INTERNAL_TOKEN = (os.getenv("AI_GUARD_INTERNAL_TOKEN") or "").strip()
# Leak drill (Plan 5 Task 9): 64 hex, generated into .env by appliance-cli. It goes only into the
# static Wasm config (stack-prepare sidecar-helper.py), never into the bundle refresh; never logged.
AI_DRILL_KEY = (os.getenv("AI_DRILL_KEY") or "").strip()
# §12.1: AI events (chain rows and their dlp_events) are kept 6 months; checkpoints are kept.


def _retention_days(raw: str | None) -> int:
    """A value below 1 or not a whole number logs one error and falls back to 183 (never to a short
    retention: a typo must not prune aggressively, and it must not stop the sidecar on any pack)."""
    text = (raw or "").strip()
    try:
        days = int(text) if text else 183
    except ValueError:
        days = 0
    if days < 1:
        logging.getLogger(__name__).error("AI_EVENT_RETENTION_DAYS is not a whole number of days >= 1; using 183")
        return 183
    return days


AI_EVENT_RETENTION_DAYS = _retention_days(os.getenv("AI_EVENT_RETENTION_DAYS"))
# HOLD: do not proxy /classify/fast until measured proof (W2-02).
DLP_ENGINE_CLASSIFY = os.getenv("DLP_ENGINE_CLASSIFY", "").lower() in ("1", "true", "yes")


# ---------- File AV scan (ClamAV; M1 PR1) ----------
# Internal compose DNS only — never bind clamd on 0.0.0.0 / LAN.
CLAMAV_HOST = (os.getenv("CLAMAV_HOST") or "clamav").strip() or "clamav"
CLAMAV_PORT = int(os.getenv("CLAMAV_PORT", "3310"))
# Community default must stay detect_only (never block).
SCAN_FAIL_MODE = (os.getenv("SCAN_FAIL_MODE") or "detect_only").strip().lower() or "detect_only"
MAX_SCAN_SIZE_MB = int(os.getenv("MAX_SCAN_SIZE_MB", "50"))
SCAN_TIMEOUT_SECONDS = float(os.getenv("SCAN_TIMEOUT_SECONDS", "30"))
FF_FILE_SCAN_ENABLED = os.getenv("FF_FILE_SCAN_ENABLED", "").lower() in ("1", "true", "yes")
SCAN_VERDICT_TTL_SECONDS = int(os.getenv("SCAN_VERDICT_TTL_SECONDS", "300"))
SCAN_INFECTED_TTL_SECONDS = int(os.getenv("SCAN_INFECTED_TTL_SECONDS", "3600"))
SCAN_INFLIGHT_TTL_SECONDS = int(os.getenv("SCAN_INFLIGHT_TTL_SECONDS", "30"))
CLAMAV_POOL_SIZE = int(os.getenv("CLAMAV_POOL_SIZE", "2"))


# ---------- DNS blocking (Blocky; M1 PR2) ----------
# API via compose DNS; host publish API only on 127.0.0.1:4000. Never dns:[blocky].
BLOCKY_API_URL = (os.getenv("BLOCKY_API_URL") or "http://blocky:4000").strip() or "http://blocky:4000"
BLOCKY_API_TOKEN = (os.getenv("BLOCKY_API_TOKEN") or "").strip()
BLOCKY_API_TOKEN_FILE = (os.getenv("BLOCKY_API_TOKEN_FILE") or "").strip()
BLOCKY_BLOCKLIST_PATH = (os.getenv("BLOCKY_BLOCKLIST_PATH") or "/data/blocky/amastan-block.txt").strip()
FF_DNS_BLOCKING_ENABLED = os.getenv("FF_DNS_BLOCKING_ENABLED", "").lower() in ("1", "true", "yes")


# ---------- One-story correlator (M2) ----------
# Correlator alone upserts Mongo investigation_cases. Never dual-write from sensors.
FF_CORRELATOR_ENABLED = os.getenv("FF_CORRELATOR_ENABLED", "").lower() in ("1", "true", "yes")
CORRELATOR_STREAM_MAXLEN = int(os.getenv("CORRELATOR_STREAM_MAXLEN", "20000"))
CORRELATOR_TRACE_TTL_SECONDS = int(os.getenv("CORRELATOR_TRACE_TTL_SECONDS", "86400"))
CORRELATOR_DLP_POLL_SECONDS = float(os.getenv("CORRELATOR_DLP_POLL_SECONDS", "60"))
CORRELATOR_DLP_POLL_LIMIT = int(os.getenv("CORRELATOR_DLP_POLL_LIMIT", "40"))
# PR11: throttle pilot.heartbeat → amastan:events (seconds per device)
CORRELATOR_PILOT_EMIT_SECONDS = int(os.getenv("CORRELATOR_PILOT_EMIT_SECONDS", "300"))
# PR14: throttle proxy.block → amastan:events per tenant+host (seconds)
CORRELATOR_PROXY_BLOCK_EMIT_SECONDS = int(os.getenv("CORRELATOR_PROXY_BLOCK_EMIT_SECONDS", "60"))
# Optional single-site label for case assembly (honesty: lab/single-site)
CASE_ASSEMBLY_SITE_ID = (os.getenv("CASE_ASSEMBLY_SITE_ID") or "lab-single").strip() or "lab-single"


# ---------- Private apps / Pomerium ZTNA HTTP (M2 PR8) ----------
# Clientless browser → Pomerium → internal HTTP app. No Windows agent. No Headscale.
FF_ZTNA_ENABLED = os.getenv("FF_ZTNA_ENABLED", "").lower() in ("1", "true", "yes")
# A0.1 / P6: enforce access_grants.valid_until on compile. On by default (product); expired grants
# drop at the next compile (every directory reconcile, ≤ DIRECTORY_DRIFT_CHECK_SECONDS). "false" opts out.
FF_ACCESS_ENFORCE_VALID_UNTIL = os.getenv("FF_ACCESS_ENFORCE_VALID_UNTIL", "true").lower() in (
    "1",
    "true",
    "yes",
)
# A0.1: recurse local member_group_refs (cycle-safe; lab appliance defaults on).
FF_ACCESS_GROUP_RECURSE = os.getenv("FF_ACCESS_GROUP_RECURSE", "").lower() in ("1", "true", "yes")
# A1: optional Keycloak realm groups as grant subjects (not a second AD bind).
FF_ACCESS_KEYCLOAK_GROUPS = os.getenv("FF_ACCESS_KEYCLOAK_GROUPS", "").lower() in (
    "1",
    "true",
    "yes",
)
# Max grant horizon when valid_until is set (A0.1 lock ≤30d).
ACCESS_VALID_UNTIL_MAX_DAYS = int(os.getenv("ACCESS_VALID_UNTIL_MAX_DAYS", "30") or "30")
POMERIUM_HEALTH_URL = (os.getenv("POMERIUM_HEALTH_URL") or "https://pomerium:443/").strip()
POMERIUM_HEALTH_TIMEOUT_SECONDS = float(os.getenv("POMERIUM_HEALTH_TIMEOUT_SECONDS", "2.0"))
POMERIUM_AUTHENTICATE_URL = (os.getenv("POMERIUM_AUTHENTICATE_URL") or "").strip()
POMERIUM_CONFIG_PATH = (os.getenv("POMERIUM_CONFIG_PATH") or "/data/pomerium/config.yaml").strip()
POMERIUM_CONFIG_TEMPLATE = (
    os.getenv("POMERIUM_CONFIG_TEMPLATE") or "/config/pomerium/config.yaml"
).strip()
# Per-box secrets (shared_secret, cookie_secret, oidc_client_secret) — mint via
# scripts/appliance/ensure-pomerium-secrets.sh; never hard-code in git.
POMERIUM_SECRETS_DIR = (
    os.getenv("POMERIUM_SECRETS_DIR") or "/config/pomerium/secrets"
).strip()
POMERIUM_OIDC_CLIENT_SECRET = (os.getenv("POMERIUM_OIDC_CLIENT_SECRET") or "").strip()
POMERIUM_OIDC_CLIENT_SECRET_FILE = (
    os.getenv("POMERIUM_OIDC_CLIENT_SECRET_FILE") or "/config/pomerium/oidc-client-secret"
).strip()


# ---------- M3 PR9 — OPA / CASB-lite / packs / audit bundle / fleet ----------
# OPA compose-internal only (never publish :8181). Wasm/Admin → sidecar only.
FF_OPA_ENABLED = os.getenv("FF_OPA_ENABLED", "").lower() in ("1", "true", "yes")
FF_CASB_ENABLED = os.getenv("FF_CASB_ENABLED", "").lower() in ("1", "true", "yes")
# C0b: when true, casb.decide() honors access_allow_users; until then half_status=metadata_only (C0a).
FF_CASB_ACCESS_ENFORCE = os.getenv("FF_CASB_ACCESS_ENFORCE", "").lower() in ("1", "true", "yes")
# monitor = log would_block only; enforce = apply eligibility filter (requires FF_CASB_ACCESS_ENFORCE).
CASB_ACCESS_MODE = (os.getenv("CASB_ACCESS_MODE") or "monitor").strip().lower() or "monitor"
# PR17: safer ChatGPT/Copilot — allow_view / block_upload overlay (not full SaaS API CASB)
FF_CASB_AI_SAFE = os.getenv("FF_CASB_AI_SAFE", "").lower() in ("1", "true", "yes")
# SaaS Data Posture (M365 Graph read-only) — separate from CASB-lite decide(); default off
FF_SAAS_POSTURE = os.getenv("FF_SAAS_POSTURE", "").lower() in ("1", "true", "yes")
SAAS_POSTURE_MAX_SCAN_BYTES = int(os.getenv("SAAS_POSTURE_MAX_SCAN_BYTES", "256000") or "256000")
SAAS_POSTURE_ALLOWED_MIMES = (
    os.getenv("SAAS_POSTURE_ALLOWED_MIMES")
    or "text/plain,text/csv,application/json,application/xml,text/html"
).strip()
SAAS_POSTURE_VAULT_DIR = (os.getenv("SAAS_POSTURE_VAULT_DIR") or "").strip()
SAAS_POSTURE_STREAM_NAME = (os.getenv("SAAS_POSTURE_STREAM_NAME") or "saas:posture:scan").strip()
SAAS_POSTURE_CONSUMER_GROUP = (
    os.getenv("SAAS_POSTURE_CONSUMER_GROUP") or "saas_posture_workers"
).strip()
SAAS_POSTURE_CONSUMER_NAME = (
    os.getenv("SAAS_POSTURE_CONSUMER_NAME") or f"saas-posture-{os.getpid()}"
).strip()
SAAS_POSTURE_STREAM_MAXLEN = int(os.getenv("SAAS_POSTURE_STREAM_MAXLEN", "10000") or "10000")
SAAS_POSTURE_READY_MAX_XLEN = int(os.getenv("SAAS_POSTURE_READY_MAX_XLEN", "8000") or "8000")
# When true, sidecar only XADDs; external posture-worker container consumes.
SAAS_POSTURE_WORKER_EXTERNAL = os.getenv("SAAS_POSTURE_WORKER_EXTERNAL", "").lower() in (
    "1",
    "true",
    "yes",
)
# Graph source: sim (default product lab) | fixture (Dev Proxy mock JSON in-process) | live
SAAS_POSTURE_GRAPH_MODE = (os.getenv("SAAS_POSTURE_GRAPH_MODE") or "sim").strip().lower() or "sim"
SAAS_POSTURE_GRAPH_FIXTURE = (os.getenv("SAAS_POSTURE_GRAPH_FIXTURE") or "").strip()
SAAS_POSTURE_GRAPH_BASE = (
    os.getenv("SAAS_POSTURE_GRAPH_BASE") or "https://graph.microsoft.com/v1.0"
).strip()
from .ai_pack.catalogue import literal_hosts_or_empty as _ai_catalogue_hosts

_CASB_AI_SAFE_HOSTS_RAW = (
    os.getenv("CASB_AI_SAFE_HOSTS")
    or ",".join(
        (
            "chatgpt.com,openai.com,copilot.microsoft.com,claude.ai,"
            "gemini.google.com,bing.com,perplexity.ai,poe.com,character.ai"
        ).split(",")
        + list(_ai_catalogue_hosts())
    )
).strip()
CASB_AI_SAFE_HOSTS = frozenset(
    h.strip().lower().rstrip(".")
    for h in _CASB_AI_SAFE_HOSTS_RAW.split(",")
    if h.strip() and "." in h.strip()
)
# PR17c: Shadow-IT polish (categories / accept-risk) — Community default off
FF_SHADOW_IT_POLISH = os.getenv("FF_SHADOW_IT_POLISH", "").lower() in ("1", "true", "yes")
# PR17d: Trap-page Envoy warn intercept — Community default off (Admin/CLI probe stays)
FF_TRAP_WARN_INTERCEPT = os.getenv("FF_TRAP_WARN_INTERCEPT", "").lower() in ("1", "true", "yes")
# PR25: external email.link emitter — Community default off (not a mail gateway)
FF_EMAIL_LINK_EMITTER = os.getenv("FF_EMAIL_LINK_EMITTER", "").lower() in ("1", "true", "yes")
# PR26: outbound case webhook notify — Community default off (not a SOAR platform)
FF_WEBHOOK_NOTIFY = os.getenv("FF_WEBHOOK_NOTIFY", "").lower() in ("1", "true", "yes")
# BG-6: inbound SOAR ack + case action stubs — Community default off (not a SOAR platform)
FF_SOAR_INBOUND = os.getenv("FF_SOAR_INBOUND", "").lower() in ("1", "true", "yes")
SOAR_INBOUND_TOKEN = (os.getenv("SOAR_INBOUND_TOKEN") or "").strip()
# BG-4 / BG-11: optional Rspamd / url.vet pack profiles — Community default off
FF_MAIL_PACK = os.getenv("FF_MAIL_PACK", "").lower() in ("1", "true", "yes")
FF_URLVET_PACK = os.getenv("FF_URLVET_PACK", "").lower() in ("1", "true", "yes")
RSPAMD_PACK_URL = (os.getenv("RSPAMD_PACK_URL") or "").strip()
URLVET_PACK_URL = (os.getenv("URLVET_PACK_URL") or "").strip()
# PR29: suspected unproxied visibility — Community default off (signal only; not bypass prevention)
FF_PROXY_COMPLIANCE_VISIBILITY = os.getenv("FF_PROXY_COMPLIANCE_VISIBILITY", "").lower() in (
    "1",
    "true",
    "yes",
)
PROXY_COMPLIANCE_WINDOW_SECONDS = int(os.getenv("PROXY_COMPLIANCE_WINDOW_SECONDS", "300") or "300")
FF_POLICY_PACKS_ENABLED = os.getenv("FF_POLICY_PACKS_ENABLED", "").lower() in ("1", "true", "yes")
FF_AUDIT_BUNDLE_ENABLED = os.getenv("FF_AUDIT_BUNDLE_ENABLED", "").lower() in ("1", "true", "yes")
FF_FLEET_ENABLED = os.getenv("FF_FLEET_ENABLED", "").lower() in ("1", "true", "yes")
OPA_URL = (os.getenv("OPA_URL") or "http://opa:8181").strip() or "http://opa:8181"
OPA_TIMEOUT_SECONDS = float(os.getenv("OPA_TIMEOUT_SECONDS", "2.0"))
OPA_POLICY_PATH = (os.getenv("OPA_POLICY_PATH") or "amastan/policy/allow").strip()
POLICY_PACK_LAB_DEMO_PATH = (
    os.getenv("POLICY_PACK_LAB_DEMO_PATH") or "/config/policy-packs/lab-demo.yaml"
).strip()
# PR28: directory of sector + lab YAML packs (edu/bank/gov/lab-demo)
POLICY_PACKS_DIR = (
    os.getenv("POLICY_PACKS_DIR") or "/config/policy-packs"
).strip() or "/config/policy-packs"
AUDIT_BUNDLE_DIR = (os.getenv("AUDIT_BUNDLE_DIR") or "/data/audit-bundles").strip()


# ---------- Edge AI classifier (optional docker-compose.ai.yml overlay) ----------

SWG_AI_CLASSIFIER_ENABLED = os.getenv("SWG_AI_CLASSIFIER_ENABLED", "0").lower() in ("1", "true", "yes")
SWG_AI_CLASSIFIER_SOCKET = os.getenv("SWG_AI_CLASSIFIER_SOCKET", "/run/ai-swg/ai-classifier.sock")
SWG_AI_SPOOL_DIR = os.getenv("SWG_AI_SPOOL_DIR", "/run/ai-swg/spool")
SWG_AI_INFER_TIMEOUT_MS = int(os.getenv("SWG_AI_INFER_TIMEOUT_MS", "500"))
# DLP edge-AI scanner only (dlp/edge_ai.py), not web classify. Stays fail-open: closed would turn a
# scanner outage into DLP BLOCK verdicts (prevent), which DLP Option-3 / detect-only does not claim.
SWG_AI_FAIL_OPEN = os.getenv("SWG_AI_FAIL_OPEN", "1").lower() in ("1", "true", "yes")

# ---------- Inline mail ingress (Envoy L4 → mail-processing-sidecar) ----------
MAIL_PROCESSING_UPSTREAM_HOST = os.getenv("MAIL_PROCESSING_UPSTREAM_HOST", "mail-processing-sidecar")
MAIL_PROCESSING_UPSTREAM_PORT = int(os.getenv("MAIL_PROCESSING_UPSTREAM_PORT", "2525"))

if DEV_MODE:
    import warnings
    warnings.warn("DEV_MODE is enabled. This is for development only and MUST be disabled in production!", stacklevel=2)

if DEV_MODE and ENVIRONMENT in ("production", "prod"):
    raise RuntimeError(
        "DEV_MODE cannot be enabled when ENVIRONMENT is production: "
        "classification and admin auth would be weakened. Set DEV_MODE=false for pilot/production."
    )

if ENVIRONMENT in ("production", "prod") and not METRICS_REQUIRE_AUTH:
    raise RuntimeError(
        "METRICS_REQUIRE_AUTH must be true when ENVIRONMENT is production. "
        "Set METRICS_REQUIRE_AUTH=true in pilot/production .env."
    )

if ENVIRONMENT in ("production", "prod") and SWG_LICENSE_AUTO_ACTIVATE:
    raise RuntimeError(
        "SWG_LICENSE_AUTO_ACTIVATE must be false when ENVIRONMENT is production. "
        "Set SWG_LICENSE_KEY in .env or activate via the admin licensing console."
    )

if not DEV_MODE and not METRICS_REQUIRE_AUTH:
    logger.warning(
        "METRICS_REQUIRE_AUTH is false while DEV_MODE is false. "
        "Set METRICS_REQUIRE_AUTH=true in production so /metrics and /hardware-metrics require admin auth."
    )

if ENVIRONMENT in ("production", "prod") and CLASSIFY_RATE_LIMIT_RPS <= 0:
    raise RuntimeError(
        "CLASSIFY_RATE_LIMIT_RPS must be > 0 when ENVIRONMENT is production. "
        "Set CLASSIFY_RATE_LIMIT_RPS in pilot/production .env."
    )

if not DEV_MODE and CLASSIFY_RATE_LIMIT_RPS <= 0:
    logger.warning(
        "CLASSIFY_RATE_LIMIT_RPS is 0 (disabled). Set a positive value in production to limit classify abuse."
    )

# The block page's forms must post where a staff browser can reach the appliance through the proxy.
# The stack start derives the data address; a layout that still ends up with a dead form says so
# (the sidecar's start log: main.py; the inbox: notifications.inbox.sync_appeal_base).
from .appeal_base import problem as _appeal_base_problem


def appeal_base_problem() -> str | None:
    """Why appeals cannot work on this appliance, or None (also None off an appliance).

    An appliance: the appliance flag Setup writes, or a data address (the classify sidecars of the
    HA layout have only that). The developer single-profile layout has neither.
    The value judged is the one this sidecar uses (APPEAL_BASE_URL above: blanks and final slashes
    already removed), by the rule the stack start uses (appeal_base.unusable)."""
    return _appeal_base_problem(
        base_url=APPEAL_BASE_URL,
        bypass_host=APPEAL_BYPASS_HOST,
        appliance=bool(SWG_APPLIANCE_MODE or SWG_DATA_IP),
        data_ip=SWG_DATA_IP,
        mgmt_ip=SWG_MGMT_IP,
        bypass_setting=APPEAL_BYPASS_HOST_SETTING,
    )

if ADMIN_ALLOW_BASIC_AUTH and "superadmin" in ADMIN_BASIC_AUTH_ROLES:
    raise RuntimeError(
        "ADMIN_BASIC_AUTH_ROLES must not include superadmin when ADMIN_ALLOW_BASIC_AUTH is enabled (B8)."
    )

if ENVIRONMENT in ("production", "prod") and ADMIN_ALLOW_BASIC_AUTH:
    raise RuntimeError(
        "ADMIN_ALLOW_BASIC_AUTH must be false when ENVIRONMENT is production. "
        "Use JWT/OIDC admin auth only."
    )


def assert_admin_surface_config() -> None:
    """Fail closed for processes that serve admin sign-in (DIAG 10C / F-131).

    Content workers (dlp-engine, dlp-worker, saas-posture-worker, mail-engine) import this
    module but never serve admin login. Their secrets files deliberately omit
    ADMIN_PASSWORD_HASH and the five F-131 keys. Keep the hash check out of module import
    so those workers can boot; the admin-serving sidecar startup path must call this before
    serving. Basic-auth guards stay at module import (B8 / B-018) so classify/jobs sidecars
    that skip this call still refuse basic auth in production. No env switch turns this off
    — only whether the process runs the call.
    """
    if ENVIRONMENT in ("production", "prod") and not ADMIN_PASSWORD_HASH_EXPLICIT:
        raise RuntimeError(
            "ADMIN_PASSWORD_HASH must be set explicitly when ENVIRONMENT is production. "
            "Do not rely on ADMIN_DEV_PASSWORD or auto-generated bootstrap credentials."
        )


def validate_config() -> list[str]:
    """Return list of config warnings (FA-088)."""
    warnings = []
    if not MONGODB_URI:
        warnings.append("MONGODB_URI unset")
    if not TRITON_URL:
        warnings.append("TRITON_URL unset")
    return warnings

# FA-087: single fail-open source
_fail_open_degraded_raw = (os.getenv("FAIL_OPEN_ON_DEGRADED") or "").strip().lower()
FAIL_OPEN_DEGRADED = FAIL_OPEN if not _fail_open_degraded_raw else _fail_open_degraded_raw in ("1", "true", "yes")


def fail_open_on_degraded(*, channel: str | None = None, wasm: bool = False) -> bool:
    """Canonical fail-open read for degraded classify / wasm / channel paths."""
    if wasm:
        return WASM_FAIL_OPEN
    ch = (channel or "web").strip().lower()
    if ch == "email":
        return EMAIL_FAIL_OPEN
    if ch == "api":
        return API_FAIL_OPEN
    return FAIL_OPEN_DEGRADED


# W8 console (Wave 6 release, founder ruling "Keep it, hidden"): "Your dashboard", the widget catalog,
# trends and the bell's single-alert page are served only when this is set (1 / true / yes). Off by
# default; read at call time like SWG_AGENT_LINUX_RELEASED (pilot/agent_package.py). The lab compose
# passes it as ${SWG_CONSOLE_W8:-0} (control sidecars). Routes: sidecar/app/console_switch.py.
CONSOLE_W8_FLAG = "SWG_CONSOLE_W8"


def console_w8_enabled() -> bool:
    """True only when ``SWG_CONSOLE_W8`` is set (1 / true / yes)."""
    return (os.getenv(CONSOLE_W8_FLAG) or "").strip().lower() in ("1", "true", "yes")
