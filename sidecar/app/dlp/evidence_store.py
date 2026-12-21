"""Wave 3 D3: optional MinIO evidence blobs for DLP cases."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

from prometheus_client import Counter

logger = logging.getLogger(__name__)

_lifecycle_applied: set[str] = set()

# Round 2 (review P2): the outcome of the last bucket expiry rule apply, shared by every process
# (sidecar workers and the external dlp-worker), so Settings > Retention shows what is in force.
LIFECYCLE_STATUS_KEY = "swg:retention:evidence_lifecycle"
swg_dlp_evidence_lifecycle_failures_total = Counter(
    "swg_dlp_evidence_lifecycle_failures_total",
    "DLP evidence bucket expiry rule (MinIO lifecycle) could not be applied; evidence is still stored",
)

# (outcome, reason): ("applied", None) or ("failed", "<reason>"); None when nothing was attempted.
LifecycleOutcome = tuple[str, str | None] | None


def evidence_store_configured() -> bool:
    return bool(
        (os.getenv("DLP_EVIDENCE_MINIO_ENDPOINT") or "").strip()
        and (os.getenv("DLP_EVIDENCE_BUCKET") or "swg-dlp-evidence").strip()
    )


def evidence_retention_days() -> int:
    """Install (env) value. The value in force is ``effective_evidence_retention_days``."""
    raw = (os.getenv("DLP_EVIDENCE_RETENTION_DAYS") or "30").strip()
    try:
        return max(0, int(raw))
    except ValueError:
        return 30


async def effective_evidence_retention_days() -> int | None:
    """Settings > Retention value over the install value, read now (BE-02).

    None when the saved value cannot be read: the bucket rule is then left as it is, never reset
    to the install value over a saved one.
    """
    from ..retention_settings import effective_days

    try:
        return await effective_days("evidence")
    except Exception as exc:  # noqa: BLE001
        logger.warning("Evidence retention in force cannot be read (%s); bucket expiry rule left as it is", exc)
        return None


def _minio_client():
    from minio import Minio  # type: ignore[import-not-found]

    endpoint = os.getenv("DLP_EVIDENCE_MINIO_ENDPOINT", "").strip()
    access = os.getenv("DLP_EVIDENCE_ACCESS_KEY", "").strip()
    secret = os.getenv("DLP_EVIDENCE_SECRET_KEY", "").strip()
    secure = os.getenv("DLP_EVIDENCE_SECURE", "").lower() in ("1", "true", "yes")
    return Minio(endpoint, access_key=access, secret_key=secret, secure=secure)


def _ensure_bucket_lifecycle_sync(client: Any, bucket: str, days: int | None) -> LifecycleOutcome:
    """E2: apply expiry lifecycle for ``days`` (the retention in force) when > 0. Not WORM.

    ``days`` None: the value in force is unknown; the bucket rule is left as it is. Returns the
    outcome to record (None when nothing was attempted: unknown days, 0, or already applied here).
    """
    if days is None:
        return None
    cache_key = f"{bucket}:{days}"
    if cache_key in _lifecycle_applied:
        return None
    if days <= 0:
        _lifecycle_applied.add(cache_key)
        return None
    try:
        from minio.commonconfig import Filter  # type: ignore[import-not-found]
        from minio.lifecycleconfig import (  # type: ignore[import-not-found]
            Expiration,
            LifecycleConfig,
            Rule,
        )

        # minio 7.2.16 (pinned) has no ``abort_incomplete_multipart_upload_days``; passing it made
        # every apply raise TypeError, so no expiry rule was ever set (found with BE-02).
        rule = Rule(
            status="Enabled",
            rule_id="dlp-evidence-expiry",
            expiration=Expiration(days=days),
            rule_filter=Filter(prefix=""),
        )
        client.set_bucket_lifecycle(bucket, LifecycleConfig([rule]))
        # One remembered value per bucket: a later change back to an earlier value re-applies.
        for stale in [k for k in _lifecycle_applied if k.startswith(f"{bucket}:")]:
            _lifecycle_applied.discard(stale)
        _lifecycle_applied.add(cache_key)
        logger.info("DLP evidence lifecycle set bucket=%s days=%s", bucket, days)
        return ("applied", None)
    except Exception as exc:
        logger.warning("DLP evidence lifecycle apply failed bucket=%s", bucket, exc_info=True)
        return ("failed", f"{type(exc).__name__}: {exc}"[:200])


async def _record_lifecycle(days: int | None, outcome: LifecycleOutcome) -> None:
    """Count a failure and store the outcome where every process and the Retention page read it."""
    if outcome is None or days is None:
        return
    state, reason = outcome
    if state == "failed":
        swg_dlp_evidence_lifecycle_failures_total.inc()
    from .. import database

    rec = {"ok": state == "applied", "days": int(days), "reason": reason, "at": datetime.now(timezone.utc).isoformat()}
    try:
        if database.redis_client is not None:
            await database.redis_client.set(LIFECYCLE_STATUS_KEY, json.dumps(rec, sort_keys=True))
    except Exception:  # noqa: BLE001 - the page then says the state could not be read / is old
        logger.warning("Could not record the evidence expiry rule outcome", exc_info=True)


async def lifecycle_status() -> dict[str, Any] | None:
    """Last recorded outcome; None when none was recorded; ``{"unreadable": True}`` on a read error."""
    from .. import database

    if database.redis_client is None:
        return {"unreadable": True}
    try:
        raw = await database.redis_client.get(LIFECYCLE_STATUS_KEY)
        if not raw:
            return None
        rec = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8"))
        return rec if isinstance(rec, dict) else {"unreadable": True}
    except Exception:  # noqa: BLE001
        logger.warning("Could not read the evidence expiry rule outcome", exc_info=True)
        return {"unreadable": True}


def _apply_lifecycle_now_sync(days: int) -> LifecycleOutcome:
    """Retry path: apply to an existing bucket even if this process remembers having applied it."""
    bucket = os.getenv("DLP_EVIDENCE_BUCKET", "swg-dlp-evidence").strip()
    try:
        client = _minio_client()
        if not client.bucket_exists(bucket):
            return None  # no evidence yet: the first write creates the bucket and sets the rule
    except Exception as exc:  # noqa: BLE001
        return ("failed", f"{type(exc).__name__}: {exc}"[:200])
    for stale in [k for k in _lifecycle_applied if k.startswith(f"{bucket}:")]:
        _lifecycle_applied.discard(stale)
    return _ensure_bucket_lifecycle_sync(client, bucket, days)


async def retry_lifecycle_if_needed() -> None:
    """Janitor run: re-apply the expiry rule when the last outcome failed or holds other days."""
    if not evidence_store_configured():
        return
    days = await effective_evidence_retention_days()
    if days is None or days <= 0:
        return
    rec = await lifecycle_status()
    if rec is not None and rec.get("ok") and rec.get("days") == days:
        return
    outcome = await asyncio.to_thread(_apply_lifecycle_now_sync, days)
    await _record_lifecycle(days, outcome)


def _put_evidence_blob_sync(
    *,
    tenant_id: str,
    correlation_id: str,
    payload: bytes,
    content_type: str,
    retention_days: int | None = None,
) -> tuple[str | None, LifecycleOutcome]:
    bucket = os.getenv("DLP_EVIDENCE_BUCKET", "swg-dlp-evidence").strip()
    key = f"{tenant_id}/{correlation_id}"
    outcome: LifecycleOutcome = None
    try:
        client = _minio_client()
        if not client.bucket_exists(bucket):
            client.make_bucket(bucket)
        # A rule that cannot be set never stops the evidence write (it is recorded and retried).
        outcome = _ensure_bucket_lifecycle_sync(client, bucket, retention_days)
        from io import BytesIO

        client.put_object(
            bucket,
            key,
            BytesIO(payload),
            length=len(payload),
            content_type=content_type,
        )
        return f"s3://{bucket}/{key}", outcome
    except Exception:
        logger.warning("DLP evidence put failed corr=%s", correlation_id, exc_info=True)
        return None, outcome


async def put_evidence_blob(
    *,
    tenant_id: str,
    correlation_id: str,
    payload: bytes,
    content_type: str = "application/octet-stream",
) -> str | None:
    """Upload masked/quarantine evidence; return s3-style URI or None if not configured."""
    if not evidence_store_configured():
        return None
    retention_days = await effective_evidence_retention_days()
    uri, outcome = await asyncio.to_thread(
        _put_evidence_blob_sync,
        tenant_id=tenant_id,
        correlation_id=correlation_id,
        payload=payload,
        content_type=content_type,
        retention_days=retention_days,
    )
    await _record_lifecycle(retention_days, outcome)
    return uri


def evidence_status_for_uri(uri: str | None) -> dict[str, Any]:
    if uri:
        return {"evidence_uri": uri, "evidence_configured": True, "evidence_status": "available"}
    if evidence_store_configured():
        return {"evidence_uri": None, "evidence_configured": True, "evidence_status": "pending"}
    return {"evidence_uri": None, "evidence_configured": False, "evidence_status": "not_configured"}
