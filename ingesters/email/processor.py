"""Classify URLs in an EML, quarantine blocks, fail-open deliver on infra faults."""

from __future__ import annotations

import asyncio
import email
import json
import logging
import re
import shutil
import time
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import httpx

from metrics import record_outcome, record_url_classified
from settings import (
    ARCHIVE_DIR,
    BYPASS_STATUS_KEY,
    CIRCUIT_FAILURE_THRESHOLD,
    CIRCUIT_RESET_SEC,
    CLASSIFY_CONCURRENCY,
    CLASSIFY_TIMEOUT_SEC,
    CLASSIFY_TOKEN,
    CLASSIFY_URL,
    DEAD_LETTER_DIR,
    DELIVERY_DIR,
    FAIL_OPEN_ENABLED,
    QUARANTINE_DIR,
    ENQUEUED_SUFFIX,
)

logger = logging.getLogger(__name__)

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
SEMAPHORE = asyncio.Semaphore(CLASSIFY_CONCURRENCY)


class ClassifyLicenseError(Exception):
    """HTTP 402 — unrecoverable billing/licensing failure."""


class ClassifyTransientError(Exception):
    """HTTP 429/503 or timeout — may fail-open when enabled."""


class CircuitOpenError(Exception):
    """Sidecar classify path is in sustained outage bypass mode."""


class _ClassifyCircuit:
    def __init__(self) -> None:
        self._failures = 0
        self._open_until = 0.0
        self._bypass_count = 0
        self._bypass_since: str | None = None

    def record_success(self) -> None:
        self._failures = 0
        if self._open_until and time.monotonic() >= self._open_until:
            self._open_until = 0.0
            self._bypass_count = 0
            self._bypass_since = None

    def record_infra_failure(self) -> None:
        self._failures += 1
        if self._failures >= CIRCUIT_FAILURE_THRESHOLD:
            self._open_until = time.monotonic() + CIRCUIT_RESET_SEC
            if not self._bypass_since:
                self._bypass_since = datetime.now(timezone.utc).isoformat()

    @property
    def bypass_active(self) -> bool:
        if not FAIL_OPEN_ENABLED:
            return False
        if self._open_until and time.monotonic() < self._open_until:
            return True
        if self._open_until and time.monotonic() >= self._open_until:
            self._open_until = 0.0
            self._failures = 0
            self._bypass_count = 0
            self._bypass_since = None
        return False

    def note_bypass_delivery(self) -> None:
        self._bypass_count += 1

    async def publish_status(self, redis) -> None:
        if redis is None:
            return
        if not self.bypass_active and self._bypass_count == 0:
            await redis.delete(BYPASS_STATUS_KEY)
            return
        payload = {
            "active": self.bypass_active,
            "count": self._bypass_count,
            "since": self._bypass_since,
            "until": datetime.fromtimestamp(self._open_until, tz=timezone.utc).isoformat()
            if self._open_until
            else None,
            "reason": "sidecar_unreachable_circuit_breaker_tripped",
        }
        await redis.set(BYPASS_STATUS_KEY, json.dumps(payload), ex=max(CIRCUIT_RESET_SEC * 2, 120))


CIRCUIT = _ClassifyCircuit()


def extract_urls_from_eml(raw: bytes) -> list[str]:
    try:
        msg = email.message_from_bytes(raw, policy=policy.default)
        parts: list[str] = []
        body = msg.get_body(preferencelist=("html", "plain"))
        if body is not None:
            parts.append(body.get_content())
        else:
            for part in msg.walk():
                if part.get_content_type() in ("text/plain", "text/html"):
                    try:
                        parts.append(part.get_content())
                    except Exception:
                        pass
        text = "\n".join(parts) if parts else raw.decode("utf-8", errors="ignore")
    except Exception:
        text = raw.decode("utf-8", errors="ignore")
    return list(dict.fromkeys(URL_RE.findall(text)))


def _license_detail(body: object) -> dict[str, Any]:
    if isinstance(body, dict):
        detail = body.get("detail", body)
        if isinstance(detail, dict):
            return detail
    return {}


async def classify_url(url: str) -> dict:
    if CIRCUIT.bypass_active:
        raise CircuitOpenError("classify circuit open")

    headers = {"Content-Type": "application/json"}
    if CLASSIFY_TOKEN:
        headers["Authorization"] = f"Bearer {CLASSIFY_TOKEN}"

    async with SEMAPHORE:
        try:
            async with httpx.AsyncClient(timeout=CLASSIFY_TIMEOUT_SEC) as client:
                response = await client.post(
                    CLASSIFY_URL,
                    json={
                        "url": url,
                        "method": "GET",
                        "channel": "email",
                        "jwt_token": CLASSIFY_TOKEN,
                    },
                    headers=headers,
                )
        except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError) as exc:
            CIRCUIT.record_infra_failure()
            raise ClassifyTransientError(str(exc)) from exc

    if response.status_code == 402:
        detail = _license_detail(response.json() if response.content else {})
        raise ClassifyLicenseError(
            f"EMAIL_FILTERING license required feature={detail.get('required_feature', 'email_filtering')}"
        )
    if response.status_code in (401, 429, 503):
        CIRCUIT.record_infra_failure()
        raise ClassifyTransientError(f"HTTP {response.status_code}")
    if response.status_code >= 500:
        CIRCUIT.record_infra_failure()
        raise ClassifyTransientError(f"HTTP {response.status_code}")

    response.raise_for_status()
    CIRCUIT.record_success()
    record_url_classified()
    return response.json()


def _should_block(result: dict) -> bool:
    verdict = str(result.get("verdict", "")).lower()
    if verdict == "block":
        return True
    score = result.get("score")
    return isinstance(score, (int, float)) and score > 0.8


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def _queued_marker(path: Path) -> Path:
    return path.with_name(f"{path.name}{ENQUEUED_SUFFIX}")


def _remove_inbox_artifacts(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
    try:
        _queued_marker(path).unlink(missing_ok=True)
    except OSError:
        pass


def _inject_header(raw: bytes, *, name: str, value: str) -> bytes:
    try:
        msg = email.message_from_bytes(raw, policy=policy.default)
        if not isinstance(msg, EmailMessage):
            msg = email.message_from_bytes(raw, policy=policy.default)
        msg[name] = value
        return msg.as_bytes(policy=policy.default)
    except Exception:
        return raw


def _write_meta(dest: Path, meta: dict[str, Any]) -> None:
    meta_path = dest.with_suffix(dest.suffix + ".json")
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")


def _quarantine_eml(path: Path, raw: bytes, *, url: str, verdict: str, score: object) -> Path | None:
    try:
        _ensure_dir(QUARANTINE_DIR)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = QUARANTINE_DIR / f"{ts}-{path.name}"
        dest.write_bytes(raw)
        try:
            _remove_inbox_artifacts(path)
        except OSError:
            pass
        meta = {
            "channel": "email",
            "event_type": "email_quarantine",
            "source_eml": path.name,
            "quarantine_path": str(dest),
            "url": url,
            "verdict": verdict,
            "score": score,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        _write_meta(dest, meta)
        logger.warning("EMAIL_QUARANTINE %s", json.dumps(meta, separators=(",", ":")))
        return dest
    except OSError:
        logger.exception("EMAIL_FAIL_CLOSED quarantine failed eml=%s url=%s", path.name, url)
        return None


def _archive_eml(path: Path, raw: bytes, *, reason: str) -> Path | None:
    try:
        _ensure_dir(ARCHIVE_DIR)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = ARCHIVE_DIR / f"{ts}-{path.name}"
        dest.write_bytes(raw)
        meta = {
            "channel": "email",
            "event_type": "email_archive",
            "source_eml": path.name,
            "archive_path": str(dest),
            "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        _write_meta(dest, meta)
        return dest
    except OSError:
        logger.exception("EMAIL archive failed eml=%s", path.name)
        return None


def _deliver_eml(path: Path, raw: bytes, *, inspected: bool, reason: str = "") -> Path | None:
    try:
        _ensure_dir(DELIVERY_DIR)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = DELIVERY_DIR / f"{ts}-{path.name}"
        payload = raw
        if not inspected:
            payload = _inject_header(
                raw,
                name="X-SWG-Inspected",
                value=f"No; reason={reason or 'sidecar_timeout_bypass'}",
            )
        else:
            payload = _inject_header(raw, name="X-SWG-Inspected", value="Yes")
        dest.write_bytes(payload)
        _remove_inbox_artifacts(path)
        return dest
    except OSError:
        logger.exception("EMAIL deliver failed eml=%s", path.name)
        return None


def _dead_letter(path: Path, raw: bytes, *, reason: str) -> None:
    try:
        _ensure_dir(DEAD_LETTER_DIR)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = DEAD_LETTER_DIR / f"{ts}-{path.name}"
        dest.write_bytes(raw)
        meta = {
            "channel": "email",
            "event_type": "email_dead_letter",
            "source_eml": path.name,
            "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        _write_meta(dest, meta)
        logger.error("EMAIL_DEAD_LETTER %s", json.dumps(meta, separators=(",", ":")))
        _remove_inbox_artifacts(path)
    except OSError:
        logger.exception("EMAIL dead-letter failed eml=%s", path.name)


def _log_bypass(path: Path, *, reason: str, message_id: str = "") -> None:
    meta = {
        "channel": "email",
        "verdict": "bypass",
        "event_type": "email_bypass",
        "reason": reason,
        "source_eml": path.name,
        "message_id": message_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    logger.warning("EMAIL_BYPASS %s", json.dumps(meta, separators=(",", ":")))


async def process_eml_file(path: Path, *, redis=None, message_id: str = "") -> bool:
    """Classify URLs and deliver/quarantine. Returns True when inbox artifacts are cleared."""
    raw = await asyncio.to_thread(path.read_bytes)
    urls = extract_urls_from_eml(raw)
    logger.info("Processing %s — %d URLs", path.name, len(urls))

    if CIRCUIT.bypass_active:
        _archive_eml(path, raw, reason="circuit_open")
        _log_bypass(path, reason="sidecar_unreachable_circuit_breaker_tripped", message_id=message_id)
        CIRCUIT.note_bypass_delivery()
        delivered = _deliver_eml(path, raw, inspected=False, reason="sidecar_unreachable_circuit_breaker_tripped")
        record_outcome("bypassed")
        await CIRCUIT.publish_status(redis)
        return delivered is not None

    if not urls:
        delivered = _deliver_eml(path, raw, inspected=True)
        record_outcome("delivered")
        return delivered is not None

    blocked = False
    block_meta: tuple[str, str, object] | None = None
    license_fault = False

    for url in urls:
        try:
            result = await classify_url(url)
            verdict = str(result.get("verdict", "unknown"))
            score = result.get("score")
            if _should_block(result):
                block_meta = (url, verdict, score)
                blocked = True
                break
        except ClassifyLicenseError as exc:
            license_fault = True
            logger.error("EMAIL_FAIL_CLOSED license eml=%s url=%s err=%s", path.name, url, exc)
            break
        except (ClassifyTransientError, CircuitOpenError) as exc:
            if not FAIL_OPEN_ENABLED:
                logger.error("EMAIL_FAIL_CLOSED infra eml=%s url=%s err=%s", path.name, url, exc)
                _dead_letter(path, raw, reason=str(exc))
                record_outcome("dead_letter")
                await CIRCUIT.publish_status(redis)
                return not path.is_file()
            _archive_eml(path, raw, reason=str(exc))
            _log_bypass(path, reason=str(exc), message_id=message_id)
            CIRCUIT.note_bypass_delivery()
            delivered = _deliver_eml(path, raw, inspected=False, reason=str(exc))
            record_outcome("bypassed")
            await CIRCUIT.publish_status(redis)
            return delivered is not None
        except Exception as exc:
            logger.exception("EMAIL_FAIL_CLOSED classify error url=%s", url)
            if FAIL_OPEN_ENABLED:
                _archive_eml(path, raw, reason="classify_exception")
                _log_bypass(path, reason="classify_exception", message_id=message_id)
                CIRCUIT.note_bypass_delivery()
                delivered = _deliver_eml(path, raw, inspected=False, reason="classify_exception")
                record_outcome("bypassed")
                await CIRCUIT.publish_status(redis)
                return delivered is not None
            logger.error(
                "EMAIL_FAIL_CLOSED held eml=%s url=%s err=%s (classify failed; not delivering, stream will retry)",
                path.name,
                url,
                exc,
            )
            record_outcome("held")
            await CIRCUIT.publish_status(redis)
            return False

    await CIRCUIT.publish_status(redis)

    if license_fault:
        _dead_letter(path, raw, reason="license_402")
        record_outcome("dead_letter")
        return not path.is_file()

    if blocked and block_meta is not None:
        url, verdict, score = block_meta
        logger.warning("EMAIL_FAIL_CLOSED url=%s verdict=%s", url, verdict)
        quarantined = _quarantine_eml(path, raw, url=url, verdict=verdict, score=score)
        record_outcome("quarantined")
        return quarantined is not None

    delivered = _deliver_eml(path, raw, inspected=True)
    record_outcome("delivered")
    return delivered is not None
