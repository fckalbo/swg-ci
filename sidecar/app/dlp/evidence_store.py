"""Wave 3 D3: optional MinIO evidence blobs for DLP cases."""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

logger = logging.getLogger(__name__)

_lifecycle_applied: set[str] = set()


def evidence_store_configured() -> bool:
    return bool(
        (os.getenv("DLP_EVIDENCE_MINIO_ENDPOINT") or "").strip()
        and (os.getenv("DLP_EVIDENCE_BUCKET") or "swg-dlp-evidence").strip()
    )


def evidence_retention_days() -> int:
    raw = (os.getenv("DLP_EVIDENCE_RETENTION_DAYS") or "30").strip()
    try:
        return max(0, int(raw))
    except ValueError:
        return 30


def _minio_client():
    from minio import Minio  # type: ignore[import-not-found]

    endpoint = os.getenv("DLP_EVIDENCE_MINIO_ENDPOINT", "").strip()
    access = os.getenv("DLP_EVIDENCE_ACCESS_KEY", "").strip()
    secret = os.getenv("DLP_EVIDENCE_SECRET_KEY", "").strip()
    secure = os.getenv("DLP_EVIDENCE_SECURE", "").lower() in ("1", "true", "yes")
    return Minio(endpoint, access_key=access, secret_key=secret, secure=secure)


def _ensure_bucket_lifecycle_sync(client: Any, bucket: str) -> None:
    """E2: apply expiry lifecycle when DLP_EVIDENCE_RETENTION_DAYS > 0. Not WORM."""
    days = evidence_retention_days()
    cache_key = f"{bucket}:{days}"
    if cache_key in _lifecycle_applied:
        return
    if days <= 0:
        _lifecycle_applied.add(cache_key)
        return
    try:
        from minio.commonconfig import Filter  # type: ignore[import-not-found]
        from minio.lifecycleconfig import (  # type: ignore[import-not-found]
            Expiration,
            LifecycleConfig,
            Rule,
        )

        rule = Rule(
            status="Enabled",
            rule_id="dlp-evidence-expiry",
            abort_incomplete_multipart_upload_days=None,
            expiration=Expiration(days=days),
            rule_filter=Filter(prefix=""),
        )
        client.set_bucket_lifecycle(bucket, LifecycleConfig([rule]))
        _lifecycle_applied.add(cache_key)
        logger.info("DLP evidence lifecycle set bucket=%s days=%s", bucket, days)
    except Exception:
        logger.warning("DLP evidence lifecycle apply failed bucket=%s", bucket, exc_info=True)


def _put_evidence_blob_sync(
    *,
    tenant_id: str,
    correlation_id: str,
    payload: bytes,
    content_type: str,
) -> str | None:
    bucket = os.getenv("DLP_EVIDENCE_BUCKET", "swg-dlp-evidence").strip()
    key = f"{tenant_id}/{correlation_id}"
    try:
        client = _minio_client()
        if not client.bucket_exists(bucket):
            client.make_bucket(bucket)
        _ensure_bucket_lifecycle_sync(client, bucket)
        from io import BytesIO

        client.put_object(
            bucket,
            key,
            BytesIO(payload),
            length=len(payload),
            content_type=content_type,
        )
        return f"s3://{bucket}/{key}"
    except Exception:
        logger.warning("DLP evidence put failed corr=%s", correlation_id, exc_info=True)
        return None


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
    return await asyncio.to_thread(
        _put_evidence_blob_sync,
        tenant_id=tenant_id,
        correlation_id=correlation_id,
        payload=payload,
        content_type=content_type,
    )


def evidence_status_for_uri(uri: str | None) -> dict[str, Any]:
    if uri:
        return {"evidence_uri": uri, "evidence_configured": True, "evidence_status": "available"}
    if evidence_store_configured():
        return {"evidence_uri": None, "evidence_configured": True, "evidence_status": "pending"}
    return {"evidence_uri": None, "evidence_configured": False, "evidence_status": "not_configured"}
