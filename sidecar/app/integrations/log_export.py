"""Customer log export configuration (Redis-backed)."""

from __future__ import annotations

import base64
import json
import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from .. import database

logger = logging.getLogger(__name__)

# W9-1 (design §2, §4, §5): secrets of a SIEM destination at rest. AES-GCM with a key derived by
# HKDF-SHA256 from the appliance JWT private key (the totp_crypto.py pattern), with W9-1's own
# salt and one info string per purpose; the TOTP strings are never reused.
ENC_PREFIX = "enc:v1:"
_NONCE_LEN = 12
_HKDF_SALT = b"amastan-siem-hkdf-v1"
_HKDF_INFO = {
    "client_key": b"amastan-siem-client-key-v1",
    "privacy_key": b"amastan-siem-privacy-key-v1",
    "webhook_url": b"amastan-siem-webhook-url-v1",
}

_CONFIG_KEY = "swg:integrations:log_export"
_DEFAULT: dict[str, Any] = {
    "enabled": False,
    "destination_type": "none",
    "webhook_url": "",
    "syslog_host": "",
    "syslog_port": 514,
    "format": "json",  # json | cef | leef
    "include_investigation_cases": True,
    "include_notifications": True,
    "batch_size": 100,
    "batch_interval_sec": 5,
    "circuit_state": "closed",
    "last_error": "",
    "buffer_pct": 0,
    # Honesty — never claim on-box SIEM replacement
    "honesty": (
        "Sends to your SIEM — does not replace SIEM. "
        "Off-box CEF/LEEF/JSON only; not WORM/HSM storage."
    ),
    # W9-1. Never ``syslog_transport`` here and never a privacy switch ON (§14.1): this dict is
    # merged under every stored row, and a stored syslog row without a transport is UDP.
    "syslog_hostname": "amastan",
    "privacy_user_code": False,
    "privacy_no_url_path": False,
    "privacy_blocks_only": False,
}


@lru_cache(maxsize=8)
def _aesgcm(key_path: str, mtime_ns: int, purpose: str):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    _ = mtime_ns  # cache key only: a rotated JWT key derives a new wrapping key
    ikm = Path(key_path).read_bytes()
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=_HKDF_SALT, info=_HKDF_INFO[purpose]).derive(ikm)
    return AESGCM(key)


def _jwt_key_path() -> Path:
    """The appliance JWT private key: the HKDF root of every W9-1 secret at rest."""
    from .. import config

    path = Path(config.JWT_PRIVATE_KEY_PATH)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[3] / path
    return path


def _cipher(purpose: str):
    path = _jwt_key_path()
    return _aesgcm(str(path), path.stat().st_mtime_ns, purpose)


def seal_secret(plain: str, purpose: str) -> str:
    """``enc:v1:`` + urlsafe-base64(nonce || ciphertext+tag) for ``purpose`` ('' stays '')."""
    text = plain or ""
    if not text or text.startswith(ENC_PREFIX):
        return text
    nonce = os.urandom(_NONCE_LEN)
    ct = _cipher(purpose).encrypt(nonce, text.encode("utf-8"), None)
    return ENC_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def open_secret(stored: str, purpose: str) -> str:
    """Decrypt an ``enc:v1:`` value; a legacy clear value is returned as it is (re-sealed at the
    next save). Raises ValueError when the value cannot be decrypted (never guessed)."""
    raw = (stored or "").strip()
    if not raw or not raw.startswith(ENC_PREFIX):
        return raw
    try:
        blob = base64.urlsafe_b64decode(raw[len(ENC_PREFIX) :].encode("ascii"))
        if len(blob) <= _NONCE_LEN:
            raise ValueError("truncated")
        return _cipher(purpose).decrypt(blob[:_NONCE_LEN], blob[_NONCE_LEN:], None).decode("utf-8")
    except Exception as exc:  # noqa: BLE001 - InvalidTag, binascii, OSError: one named failure
        raise ValueError(f"cannot decrypt the stored {purpose}") from exc


def webhook_url_of(cfg: dict[str, Any]) -> str:
    """The webhook URL of a config row, decrypted ('' when unset or unreadable, logged)."""
    try:
        return open_secret(str(cfg.get("webhook_url") or ""), "webhook_url").strip()
    except ValueError:
        logger.error("SIEM webhook URL cannot be decrypted (JWT key changed?): treated as unset")
        return ""


def syslog_transport_of(cfg: dict[str, Any]) -> str:
    """``tls`` or ``udp``. A stored syslog row without a transport is UDP (r1.1.0, §14.1)."""
    return "tls" if str(cfg.get("syslog_transport") or "").strip().lower() == "tls" else "udp"


async def get_stored_log_export_row() -> dict[str, Any] | None:
    """The stored row as it is (no defaults merged), or None when nothing is stored. Raises when
    Redis cannot be read: the PUT must not mistake an outage for a new destination."""
    r = database.redis_client
    if r is None:
        raise RuntimeError("Redis not available")
    raw = await r.get(_CONFIG_KEY)
    if not raw:
        return None
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else None


async def get_log_export_config() -> dict[str, Any]:
    r = database.redis_client
    if r is None:
        return dict(_DEFAULT)
    try:
        raw = await r.get(_CONFIG_KEY)
        if not raw:
            return dict(_DEFAULT)
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {**_DEFAULT, **parsed}
    except Exception:
        logger.warning("log export config load failed", exc_info=True)
    return dict(_DEFAULT)


async def save_log_export_config(data: dict[str, Any]) -> dict[str, Any]:
    r = database.redis_client
    if r is None:
        raise RuntimeError("Redis not available")
    current = await get_log_export_config()
    merged = {**current, **data}
    await r.set(_CONFIG_KEY, json.dumps(merged))
    return merged


def mask_webhook_url(url: str | None) -> str:
    """``scheme://host[:port]`` only. The path and query can carry a token: never any of it."""
    from urllib.parse import urlsplit

    url = (url or "").strip()
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return ""
    if not host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    scheme = (parts.scheme or "").lower()
    return f"{scheme}://{host}{f':{port}' if port else ''}"


def circuit_closed_fields() -> dict[str, Any]:
    """Fields that close the SIEM delivery circuit (success, Save, or a successful Test)."""
    return {
        "circuit_state": "closed",
        "last_error": "",
        "circuit_opened_at": None,
        "circuit_retry_at": None,
        "circuit_probe_failures": 0,
    }


def sample_export_event() -> dict[str, Any]:
    """Example SIEM payload for admin download (includes One Story case fields)."""
    return {
        "schema_version": 1,
        "timestamp": "2026-06-22T12:00:00Z",
        "event_type": "investigation_case",
        "channel": "web",
        "url": "freewebcounter.com",
        "verdict": "open",
        "tenant_id": "global",
        "user_id": r"CORP\Administrator",
        "details": {
            "case_id": "sample-case-id",
            "device_id": "3da96525-e544-4f88-a9a4-47b31ab31b62",
            "hostname": "WIN11-01",
            "hosts": ["freewebcounter.com"],
            "trace_id": "sample-trace",
            "files": [{"sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}],
        },
        "source": {"collection": "investigation_cases", "mongo_id": "sample-case-id"},
        "honesty": (
            "Sends to your SIEM — does not replace SIEM. "
            "Off-box CEF/LEEF/JSON only; not WORM/HSM storage."
        ),
    }


def normalize_format(fmt: str | None) -> str:
    f = (fmt or "json").strip().lower()
    return f if f in ("json", "cef", "leef") else "json"


def enterprise_sku_ok() -> bool:
    """Soft SKU gate: Community/OSS may configure for lab; honesty marks Enterprise."""
    from .. import config

    sku = (getattr(config, "SWG_SKU", None) or "community-lite").strip().lower()
    return sku not in ("sku-25", "community-lite", "community-standard", "oss", "community")


# ---------- W9-1e: the exporter's heartbeat and the effective egress gate (§12.4, §13.11, §14.8) ----------

EXPORTER_STATUS_KEY = "swg:siem:exporter:status"
SIEM_TEST_REQ_KEY = "swg:siem:test:req"
SIEM_TEST_RES_PREFIX = "swg:siem:test:res:"
# The close of the egress gate is debounced by the host for 60 s (``degraded``); the exporter,
# Health, the page and the inbox apply the same belt again from ``not_ready_since``.
EGRESS_BELT_SEC = 60.0


def _stale_sec() -> float:
    try:
        return float(os.getenv("SIEM_EXPORTER_STALE_SEC", "30"))
    except ValueError:
        return 30.0


def effective_egress(state: Any, reason: Any, not_ready_since: Any, now: float) -> dict[str, Any]:
    """``ready`` / ``degraded`` (inside the 60 s belt, with ``closes_in_sec``) / ``not_ready``.
    A degraded state past the belt, or with a missing, non-numeric or future start, is not_ready
    with the same reason: never "still sending" while the exporter refuses (R4d)."""
    reason_s = str(reason) if reason not in (None, "") else None
    if state == "ready":
        return {"state": "ready", "reason": None}
    if state == "degraded":
        since: float | None
        try:
            since = float(not_ready_since) if not isinstance(not_ready_since, bool) else None
        except (TypeError, ValueError):
            since = None
        if since is not None and 0 <= now - since < EGRESS_BELT_SEC:
            left = max(1, int(EGRESS_BELT_SEC - (now - since) + 0.999))
            return {"state": "degraded", "reason": reason_s, "closes_in_sec": left, "not_ready_since": since}
    return {"state": "not_ready", "reason": reason_s}


def export_path_from_heartbeat(raw: Any, now: float) -> dict[str, Any]:
    """The export path as the sidecar sees it from the exporter heartbeat (never green on missing
    or malformed data): ready | degraded | not_ready | exporter_down | unknown."""
    if isinstance(raw, BaseException):
        return {"state": "unknown", "reason": "status_unreadable"}
    if raw in (None, b"", ""):
        return {"state": "exporter_down", "reason": "exporter_down"}
    try:
        beat = json.loads(raw)
    except (TypeError, ValueError):
        return {"state": "unknown", "reason": "status_unreadable"}
    if not isinstance(beat, dict):
        return {"state": "unknown", "reason": "status_unreadable"}
    try:
        at = float(beat.get("at"))
    except (TypeError, ValueError):
        return {"state": "unknown", "reason": "status_unreadable"}
    if now - at > _stale_sec() or at - now > _stale_sec():
        return {"state": "exporter_down", "reason": "exporter_down"}
    view = effective_egress(beat.get("egress_state"), beat.get("reason"), beat.get("not_ready_since"), now)
    view.pop("not_ready_since", None)
    if beat.get("last_error"):
        view["last_error"] = str(beat.get("last_error"))[:500]
    return view
