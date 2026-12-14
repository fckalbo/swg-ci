"""Environment-driven sidecar configuration (Redis, Mongo, JWT, workers, observability)."""

import logging
import os
import secrets
import bcrypt

logger = logging.getLogger(__name__)

# ---------- Kasm API configuration ----------
# Full URL to the Kasm session request API (must include path, e.g. .../api/public/request_kasm).
KASM_ENDPOINT = os.getenv("KASM_ENDPOINT", "https://kasm:443/api/public/request_kasm")
KASM_API_KEY = os.getenv("KASM_API_KEY")
KASM_API_SECRET = os.getenv("KASM_API_SECRET")
KASM_USER_ID = os.getenv("KASM_USER_ID")
KASM_IMAGE_ID = os.getenv("KASM_IMAGE_ID")
# httpx TLS verify for Kasm only (default true). Set KASM_TLS_VERIFY=false for typical self-signed Kasm installs.
KASM_TLS_VERIFY = os.getenv("KASM_TLS_VERIFY", "true").lower() in ("1", "true", "yes")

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

# ---------- Blocklist in-memory replica (Redis = source of truth) ----------
BLOCKLIST_LOCAL_ENABLED = os.getenv("BLOCKLIST_LOCAL_ENABLED", "true").lower() in ("1", "true", "yes")
BLOCKLIST_BOOTSTRAP_TENANTS = [
    t.strip()
    for t in (os.getenv("BLOCKLIST_BOOTSTRAP_TENANTS") or "global").split(",")
    if t.strip()
]
BLOCKLIST_PUBSUB_CHANNEL = (os.getenv("BLOCKLIST_PUBSUB_CHANNEL") or "swg:blocklist:events").strip()
BLOCKLIST_PUBSUB_ENABLED = os.getenv("BLOCKLIST_PUBSUB_ENABLED", "true").lower() in ("1", "true", "yes")
BLOCKLIST_POLL_SECONDS = int(os.getenv("BLOCKLIST_POLL_SECONDS", "120"))
BLOCKLIST_LOAD_TIMEOUT_SECONDS = int(os.getenv("BLOCKLIST_LOAD_TIMEOUT_SECONDS", "120"))

# ---------- ML init (startup vs lazy first use) ----------
SENTENCE_MODEL_EAGER = os.getenv("SENTENCE_MODEL_EAGER", "false").lower() in ("1", "true", "yes")
LAZY_MILVUS_INIT = os.getenv("LAZY_MILVUS_INIT", "true").lower() in ("1", "true", "yes")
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
EDGE_POLICY_BLOOM_BITS = int(os.getenv("EDGE_POLICY_BLOOM_BITS", "2000000"))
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

# ---------- ML path tuning ----------
CLASSIFY_FETCH_PAGE_TEXT = os.getenv("CLASSIFY_FETCH_PAGE_TEXT", "true").lower() in ("1", "true", "yes")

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


def _resolve_appeal_bypass_host() -> str:
    """Hostname allowed for Wasm L0 POST /appeal bypass (must match gateway vhost)."""
    explicit = (os.getenv("APPEAL_BYPASS_HOST") or "").strip().lower()
    if explicit:
        return explicit
    if APPEAL_BASE_URL:
        from urllib.parse import urlparse

        host = (urlparse(APPEAL_BASE_URL).hostname or "").strip().lower()
        if host:
            return host
    return "127.0.0.1"


APPEAL_BYPASS_HOST = _resolve_appeal_bypass_host()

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

# ---------- JWT & Identity Configuration ----------
DEV_MODE = os.getenv("DEV_MODE", "false").lower() == "true"

ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH")
if not ADMIN_PASSWORD_HASH:
    _dev_password = (os.getenv("ADMIN_DEV_PASSWORD") or "CHANGE_ME_LAB_PASSWORD").strip()
    if _dev_password and not os.getenv("ADMIN_PASSWORD_HASH"):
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
                "ADMIN_PASSWORD_HASH not set; using auto-generated admin credentials (DEV_MODE). "
                "Set ADMIN_PASSWORD_HASH before production."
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
# Per-tenant classify rate limit (requests per second, Redis counter). 0 = disabled (dev default).
# Per-tenant classify rate limit (requests per second, Redis counter). 0 = disabled (dev default).
CLASSIFY_RATE_LIMIT_RPS = int(
    os.getenv("CLASSIFY_RATE_LIMIT_RPS", "100" if _IS_PRODUCTION_ENV else "0")
)
# Lab load tests: POST /lab/benchmark/upload echo (disable in customer production).
LAB_BENCHMARK_UPLOAD = os.getenv("LAB_BENCHMARK_UPLOAD", "").lower() in ("1", "true", "yes")
# Mongo classify audit retention (leader traffic janitor deletes requests older than N days).
TRAFFIC_RETENTION_DAYS = int(os.getenv("TRAFFIC_RETENTION_DAYS", "30"))
# Redis classify cache TTL (seconds); capped at 3600 in cache_invalidation.get_classify_cache_ttl_seconds.
CLASSIFY_CACHE_TTL_SECONDS = int(os.getenv("CLASSIFY_CACHE_TTL_SECONDS", "3600"))
# Traffic janitor batched delete (H6-21 polish).
TRAFFIC_JANITOR_BATCH_SIZE = int(os.getenv("TRAFFIC_JANITOR_BATCH_SIZE", "1000"))
TRAFFIC_JANITOR_BATCH_PAUSE_SECONDS = float(os.getenv("TRAFFIC_JANITOR_BATCH_PAUSE_SECONDS", "0.1"))
# Rate limits: trust X-Forwarded-For only when the TCP peer is in TRUSTED_PROXY_IPS.
TRUST_PROXY_CLIENT_IP = os.getenv("TRUST_PROXY_CLIENT_IP", "false").lower() in ("1", "true", "yes")
TRUSTED_PROXY_IPS = (os.getenv("TRUSTED_PROXY_IPS") or "").strip()

# ML pipeline back-pressure and deadline (Wasm dispatch_http_call uses 10s; stay under route timeout).
CLASSIFY_ML_MAX_INFLIGHT = max(1, int(os.getenv("CLASSIFY_ML_MAX_INFLIGHT", "32")))
CLASSIFY_SLOT_WAIT_TIMEOUT_SECONDS = float(os.getenv("CLASSIFY_SLOT_WAIT_TIMEOUT_SECONDS", "8"))
CLASSIFY_PIPELINE_TIMEOUT_SECONDS = float(os.getenv("CLASSIFY_PIPELINE_TIMEOUT_SECONDS", "9.5"))

# When true, POST /classify emits one JSON line per request on stdout (docker logs); see classifier timing payload.
LOG_CLASSIFY_TIMING = os.getenv("LOG_CLASSIFY_TIMING", "").lower() in ("1", "true", "yes")
# Degraded paths (Redis circuit open, Triton timeout, classify errors): allow (default) vs block.
# Wasm filter still fail-opens on sidecar timeout/parse errors unless rebuilt with stricter policy.
FAIL_OPEN = os.getenv(
    "FAIL_OPEN",
    "false" if _IS_PRODUCTION_ENV else "true",
).lower() in ("1", "true", "yes")
# Per-channel fail-open overrides (email defaults fail-closed for security).
EMAIL_FAIL_OPEN = os.getenv("EMAIL_FAIL_OPEN", "false").lower() in ("1", "true", "yes")
API_FAIL_OPEN = os.getenv(
    "API_FAIL_OPEN",
    "true" if not _IS_PRODUCTION_ENV else "false",
).lower() in ("1", "true", "yes")
# Wasm L0 sidecar callback degradation (independent of sidecar FAIL_OPEN).
WASM_FAIL_OPEN = os.getenv("WASM_FAIL_OPEN", "false").lower() in ("1", "true", "yes")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "RS256")
# PEM paths for local service JWTs. Key type is inferred (RS256 for RSA PEM, ES256 for EC P-256 PEM).
JWT_PUBLIC_KEY_PATH = os.getenv("JWT_PUBLIC_KEY_PATH", "config/jwt/public.pem")
JWT_PRIVATE_KEY_PATH = os.getenv("JWT_PRIVATE_KEY_PATH", "config/jwt/private.pem")
# Audience separation (B7): admin console tokens must not work on /classify and vice versa.
JWT_AUDIENCE_ADMIN = (os.getenv("JWT_AUDIENCE_ADMIN") or "swg-admin-api").strip()
JWT_AUDIENCE_CLASSIFY = (os.getenv("JWT_AUDIENCE_CLASSIFY") or "swg-classify").strip()
JWT_AUDIENCE_PILOT = (os.getenv("JWT_AUDIENCE_PILOT") or "swg-pilot-device").strip()
JWT_ISSUER = (os.getenv("JWT_ISSUER") or "swg-sidecar").strip()
JWT_REQUIRE_AUDIENCE = os.getenv("JWT_REQUIRE_AUDIENCE", "true").lower() in ("1", "true", "yes")
LOGIN_ACCESS_TOKEN_TTL_SECONDS = int(os.getenv("LOGIN_ACCESS_TOKEN_TTL_SECONDS", "28800"))
PILOT_DEVICE_TOKEN_TTL_SECONDS = int(os.getenv("PILOT_DEVICE_TOKEN_TTL_SECONDS", str(86400 * 365)))
PILOT_ENROLL_RATE_LIMIT_PER_HOUR = int(os.getenv("PILOT_ENROLL_RATE_LIMIT_PER_HOUR", "10"))
PILOT_STALE_HEARTBEAT_DAYS = int(os.getenv("PILOT_STALE_HEARTBEAT_DAYS", "30"))

# BFF admin session (R12): HttpOnly cookie → Redis → JWT (never exposed to browser JS).
ADMIN_SESSION_COOKIE = os.getenv("ADMIN_SESSION_COOKIE", "true").lower() in ("1", "true", "yes")
ADMIN_SESSION_COOKIE_NAME = os.getenv("ADMIN_SESSION_COOKIE_NAME", "swg_admin_session")
ADMIN_SESSION_COOKIE_PATH = os.getenv("ADMIN_SESSION_COOKIE_PATH", "/")
ADMIN_SESSION_TTL_SECONDS = int(
    os.getenv("ADMIN_SESSION_TTL_SECONDS", str(LOGIN_ACCESS_TOKEN_TTL_SECONDS))
)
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

# Backup archives (superadmin); created under this directory on the sidecar host.
BACKUP_DIRECTORY = (os.getenv("BACKUP_DIRECTORY") or "/var/lib/swg-backups").strip() or "/var/lib/swg-backups"

# Appliance / host network (VNA mode): read-only host NIC via privileged host agent socket.
SWG_APPLIANCE_MODE = os.getenv("SWG_APPLIANCE_MODE", "0").lower() in ("1", "true", "yes")
SWG_HOST_AGENT_SOCKET = os.getenv("SWG_HOST_AGENT_SOCKET", "/run/ai-swg/host-agent.sock")
# Shared secret for privileged host-agent UDS (empty = auth disabled for local dev).
SWG_HOST_AGENT_TOKEN = (os.getenv("SWG_HOST_AGENT_TOKEN") or "").strip()
SWG_APPLIANCE_SETUP_GATE = os.getenv("SWG_APPLIANCE_SETUP_GATE", "1").lower() in ("1", "true", "yes")
# When host-agent UDS is down, treat appliance as not configured (fail closed).
SWG_APPLIANCE_SETUP_GATE_STRICT = os.getenv("SWG_APPLIANCE_SETUP_GATE_STRICT", "1").lower() in ("1", "true", "yes")

# Centralized logs (Loki); BFF never forwards raw LogQL from clients.
LOKI_URL = (os.getenv("LOKI_URL") or "http://loki:3100").rstrip("/")
# Comma-separated Docker container names allowed in Logs API (must match Promtail `container` label).
# Includes single-replica compose names (docker-compose.yml) and HA names (docker-compose.ha.yml).
# HA stack (`docker-compose.ha.yml`) container names + optional single-replica aliases used in root compose.
_LOG_ALLOWLIST_DEFAULT = (
    "swg-haproxy,swg-envoy-a,swg-envoy-b,swg-envoy,swg-sidecar-a,swg-sidecar-b,swg-sidecar,swg-redis,swg-mongo,"
    "swg-triton,milvus-standalone,milvus-etcd,milvus-minio,swg-keycloak,swg-prometheus,swg-loki,swg-grafana,"
    "swg-promtail,swg-tempo,swg-otel-collector,swg-kasm"
)
LOG_SERVICE_ALLOWLIST = frozenset(
    x.strip()
    for x in (os.getenv("LOG_SERVICE_ALLOWLIST") or _LOG_ALLOWLIST_DEFAULT).split(",")
    if x.strip()
)
# Legacy flags (kept for env compatibility). ``/api/logs/services`` does **not** call Loki; picker = allowlist only.
LOG_DISCOVERY_ENABLED = os.getenv("LOG_DISCOVERY_ENABLED", "true").lower() == "true"
LOG_DISCOVERY_LOOKBACK_DAYS = int(os.getenv("LOG_DISCOVERY_LOOKBACK_DAYS", "7"))
_LOG_DISCOVERY_IGNORE_PREFIXES_DEFAULT = "adminkasm.io_,adminkasm.lo_"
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
SWG_LICENSE_AUTO_ACTIVATE = os.getenv(
    "SWG_LICENSE_AUTO_ACTIVATE",
    "false" if _IS_PRODUCTION_ENV else ("true" if DEV_MODE else "false"),
).lower() in ("1", "true", "yes")

# ---------- Shadow IT analytics (V2) ----------
SHADOW_IT_ENABLED = os.getenv("SHADOW_IT_ENABLED", "true").lower() in ("1", "true", "yes")
SHADOW_IT_INTERVAL_SECONDS = int(os.getenv("SHADOW_IT_INTERVAL_SECONDS", "3600"))
SHADOW_IT_ANALYSIS_HOURS = int(os.getenv("SHADOW_IT_ANALYSIS_HOURS", "24"))

# ---------- DLP streaming scanner (V3) ----------
DLP_ENABLED = os.getenv("DLP_ENABLED", "true").lower() in ("1", "true", "yes")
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
DLP_TAP_STREAM_NAME = os.getenv("DLP_TAP_STREAM_NAME", "swg:dlp:tap:chunks")
DLP_TAP_CONSUMER_GROUP = os.getenv("DLP_TAP_CONSUMER_GROUP", "dlp_tap_workers")
DLP_TAP_CONSUMER_NAME = os.getenv("DLP_TAP_CONSUMER_NAME", f"dlp-tap-worker-{os.getpid()}")
DLP_TAP_STREAM_MAXLEN = int(os.getenv("DLP_TAP_STREAM_MAXLEN", "50000"))
DLP_TAP_BLOCK_MS = int(os.getenv("DLP_TAP_BLOCK_MS", "2000"))
DLP_TAP_BATCH_SIZE = int(os.getenv("DLP_TAP_BATCH_SIZE", "32"))

# ---------- Edge AI classifier (optional docker-compose.ai.yml overlay) ----------
SWG_AI_CLASSIFIER_ENABLED = os.getenv("SWG_AI_CLASSIFIER_ENABLED", "0").lower() in ("1", "true", "yes")
SWG_AI_CLASSIFIER_SOCKET = os.getenv("SWG_AI_CLASSIFIER_SOCKET", "/run/ai-swg/ai-classifier.sock")
SWG_AI_SPOOL_DIR = os.getenv("SWG_AI_SPOOL_DIR", "/run/ai-swg/spool")
SWG_AI_INFER_TIMEOUT_MS = int(os.getenv("SWG_AI_INFER_TIMEOUT_MS", "500"))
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

if not DEV_MODE and CLASSIFY_RATE_LIMIT_RPS <= 0:
    logger.warning(
        "CLASSIFY_RATE_LIMIT_RPS is 0 (disabled). Set a positive value in production to limit classify abuse."
    )

if ADMIN_ALLOW_BASIC_AUTH and "superadmin" in ADMIN_BASIC_AUTH_ROLES:
    raise RuntimeError(
        "ADMIN_BASIC_AUTH_ROLES must not include superadmin when ADMIN_ALLOW_BASIC_AUTH is enabled (B8)."
    )

if ENVIRONMENT in ("production", "prod") and ADMIN_ALLOW_BASIC_AUTH:
    logger.warning(
        "ADMIN_ALLOW_BASIC_AUTH is enabled in production — use JWT-only admin auth when possible."
    )

