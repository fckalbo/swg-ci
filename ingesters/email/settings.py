"""Environment configuration for the email ingester."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlparse


def _env_bool(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).lower() in ("1", "true", "yes")


def redis_connection_kwargs(*, db: int | None = None) -> dict[str, object]:
    raw = os.getenv("EMAIL_REDIS_URL", os.getenv("REDIS_URL", "redis://redis:6379/0"))
    parsed = urlparse(raw)
    selected_db = db
    if selected_db is None:
        path = (parsed.path or "/0").strip("/") or "0"
        selected_db = int(path)
    return {
        "host": parsed.hostname or "redis",
        "port": parsed.port or 6379,
        "password": (os.getenv("REDIS_PASSWORD") or "").strip() or None,
        "db": selected_db,
        "decode_responses": True,
        "socket_connect_timeout": 5,
        "socket_timeout": None,
    }


STREAM_NAME = os.getenv("EMAIL_INGEST_STREAM", "swg:ingest:email")
CONSUMER_GROUP = os.getenv("EMAIL_INGEST_CONSUMER_GROUP", "swg-email-ingesters")
CONSUMER_NAME = os.getenv("EMAIL_INGEST_CONSUMER_NAME", os.getenv("HOSTNAME", "email-ingester-1"))
STREAM_MAXLEN = int(os.getenv("EMAIL_INGEST_STREAM_MAXLEN", "10000"))

CLASSIFY_URL = os.getenv("EMAIL_CLASSIFY_URL", "http://127.0.0.1:8010/classify")
CLASSIFY_TOKEN = os.getenv("EMAIL_CLASSIFY_BEARER", "")
CLASSIFY_CONCURRENCY = int(os.getenv("EMAIL_CLASSIFY_CONCURRENCY", "5"))
CLASSIFY_TIMEOUT_SEC = float(os.getenv("EMAIL_CLASSIFY_TIMEOUT_SEC", "10"))

DEDUPE_REDIS_DB = int(os.getenv("EMAIL_DEDUPE_REDIS_DB", "1"))
DEDUPE_TTL_SEC = int(os.getenv("EMAIL_DEDUPE_TTL_SEC", "3600"))

WATCH_DIR = Path(os.getenv("EMAIL_EML_WATCH_DIR", "/data/eml-inbox"))
ENQUEUED_SUFFIX = os.getenv("EMAIL_ENQUEUED_SUFFIX", ".queued")
QUARANTINE_DIR = Path(os.getenv("EMAIL_QUARANTINE_DIR", "/var/lib/ai-swg/quarantine"))
DELIVERY_DIR = Path(os.getenv("EMAIL_DELIVERY_DIR", "/data/eml-outbox"))
ARCHIVE_DIR = Path(os.getenv("EMAIL_ARCHIVE_DIR", "/var/lib/ai-swg/email-archive"))
DEAD_LETTER_DIR = Path(os.getenv("EMAIL_DEAD_LETTER_DIR", "/var/lib/ai-swg/email-dead-letter"))

SMTP_PORT = int(os.getenv("EMAIL_SMTP_PORT", "2525"))
SMTP_ENABLED = _env_bool("EMAIL_SMTP_ENABLED", "0")

FAIL_OPEN_ENABLED = _env_bool("EMAIL_FAIL_OPEN_ENABLED", "0")
CIRCUIT_FAILURE_THRESHOLD = int(os.getenv("EMAIL_CIRCUIT_FAILURE_THRESHOLD", "3"))
CIRCUIT_RESET_SEC = int(os.getenv("EMAIL_CIRCUIT_RESET_SEC", "60"))

BYPASS_STATUS_KEY = os.getenv("EMAIL_BYPASS_STATUS_KEY", "swg:email:bypass_status")

METRICS_PORT = int(os.getenv("EMAIL_METRICS_PORT", "9105"))
