"""Shared artifact store for report jobs and audit_bundle ZIPs."""

from __future__ import annotations

import json
import logging
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import config, database
from ..retention_settings import activity_days_for_reads
from .catalog import RETENTION_CAPS

logger = logging.getLogger(__name__)

ARTIFACT_KINDS = ("report", "audit_bundle", "case_export")


def configured_root() -> Path:
    """Where report artifacts go (not created here)."""
    raw = (getattr(config, "REPORT_ARTIFACT_DIR", None) or "").strip()
    if not raw:
        raw = (getattr(config, "AUDIT_BUNDLE_DIR", None) or "/data/audit-bundles").strip()
        raw = str(Path(raw).parent / "report-artifacts")
    return Path(raw or "/data/report-artifacts")


def _root() -> Path:
    path = configured_root()
    path.mkdir(parents=True, exist_ok=True)
    return path


def new_job_id() -> str:
    return uuid.uuid4().hex


def build_manifest(
    *,
    artifact_kind: str,
    report_id: str | None,
    period: str | None,
    boundary: str | None,
    from_ts: float | None,
    to_ts: float | None,
    tz: str | None,
    data_retention_days: int,
    coverage: str,
    left_network: bool,
    honesty_markers: list[str] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    m: dict[str, Any] = {
        "artifact_kind": artifact_kind,
        "report_id": report_id,
        "period": period,
        "boundary": boundary,
        "from_ts": from_ts,
        "to_ts": to_ts,
        "tz": tz or "UTC",
        "generated_on": "appliance",
        "generated_at": now.isoformat(),
        "left_network": bool(left_network),
        "data_retention_days": int(data_retention_days),
        "coverage": coverage,
        "honesty_markers": list(honesty_markers or []),
        "csv_schema_version": 1,
    }
    if extra:
        m.update(extra)
    return m


async def save_bytes(
    *,
    job_id: str,
    tenant_id: str,
    artifact_kind: str,
    filename: str,
    body: bytes,
    content_type: str,
    manifest: dict[str, Any],
    status: str = "ok",
    created_by: str = "system",
    leader_epoch: str | None = None,
    dedupe_key: str | None = None,
) -> dict[str, Any]:
    """Write file + Mongo meta; prune older report artifacts for same report_id/period."""
    root = _root()
    rel = f"{tenant_id}/{artifact_kind}/{filename}"
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    manifest_path = path.with_suffix(path.suffix + ".manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2, default=str), encoding="utf-8")

    now = datetime.now(UTC)
    doc = {
        "job_id": job_id,
        "tenant_id": tenant_id,
        "artifact_kind": artifact_kind,
        "report_id": manifest.get("report_id"),
        "period": manifest.get("period"),
        "boundary": manifest.get("boundary"),
        "from_ts": manifest.get("from_ts"),
        "to_ts": manifest.get("to_ts"),
        "tz": manifest.get("tz"),
        "coverage": manifest.get("coverage"),
        "data_retention_days": manifest.get("data_retention_days"),
        "left_network": manifest.get("left_network"),
        "honesty_markers": manifest.get("honesty_markers") or [],
        "filename": filename,
        "path": str(path),
        "manifest_path": str(manifest_path),
        "content_type": content_type,
        "size_bytes": len(body),
        "status": status,
        "created_at": now,
        "created_by": created_by,
        "leader_epoch": leader_epoch,
        "dedupe_key": dedupe_key,
        "manifest": manifest,
    }
    coll = getattr(database, "report_artifacts_collection", None)
    if coll is not None:
        if dedupe_key:
            existing = await coll.find_one(
                {"tenant_id": tenant_id, "dedupe_key": dedupe_key, "status": "ok"}
            )
            if existing:
                return {
                    "job_id": existing.get("job_id"),
                    "deduped": True,
                    "filename": existing.get("filename"),
                    "path": existing.get("path"),
                    "size_bytes": existing.get("size_bytes"),
                    "manifest": existing.get("manifest") or manifest,
                }
        await coll.insert_one(doc)
        if artifact_kind == "report" and manifest.get("report_id") and manifest.get("period"):
            await prune_report_artifacts(
                tenant_id=tenant_id,
                report_id=str(manifest["report_id"]),
                period=str(manifest["period"]),
            )
    return {
        "job_id": job_id,
        "deduped": False,
        "filename": filename,
        "path": str(path),
        "size_bytes": len(body),
        "manifest": manifest,
    }


async def register_external_file(
    *,
    tenant_id: str,
    artifact_kind: str,
    filename: str,
    path: str,
    size_bytes: int,
    sha256: str | None = None,
    created_by: str = "admin",
    honesty_markers: list[str] | None = None,
    extra_manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Register an existing Audit ZIP (or case export) without moving it."""
    job_id = new_job_id()
    retention = await activity_days_for_reads()
    manifest = build_manifest(
        artifact_kind=artifact_kind,
        report_id=None,
        period=None,
        boundary=None,
        from_ts=None,
        to_ts=None,
        tz="UTC",
        data_retention_days=retention,
        coverage="n/a",
        left_network=False,
        honesty_markers=honesty_markers or [],
        extra={"sha256": sha256, "source_path": path, **(extra_manifest or {})},
    )
    now = datetime.now(UTC)
    doc = {
        "job_id": job_id,
        "tenant_id": tenant_id,
        "artifact_kind": artifact_kind,
        "filename": filename,
        "path": path,
        "size_bytes": size_bytes,
        "status": "ok",
        "created_at": now,
        "created_by": created_by,
        "manifest": manifest,
        "sha256": sha256,
    }
    coll = getattr(database, "report_artifacts_collection", None)
    if coll is not None:
        await coll.insert_one(doc)
    return {"job_id": job_id, "filename": filename, "path": path, "manifest": manifest}


async def prune_report_artifacts(*, tenant_id: str, report_id: str, period: str) -> int:
    """Delete oldest files beyond RETENTION_CAPS for this report_id+period."""
    coll = getattr(database, "report_artifacts_collection", None)
    if coll is None:
        return 0
    cap = int(RETENTION_CAPS.get(period, 90))
    cursor = (
        coll.find(
            {
                "tenant_id": tenant_id,
                "artifact_kind": "report",
                "report_id": report_id,
                "period": period,
                "status": "ok",
            }
        )
        .sort("created_at", -1)
    )
    kept = 0
    removed = 0
    async for doc in cursor:
        kept += 1
        if kept <= cap:
            continue
        path = doc.get("path")
        mpath = doc.get("manifest_path")
        try:
            if path:
                Path(path).unlink(missing_ok=True)
            if mpath:
                Path(mpath).unlink(missing_ok=True)
        except OSError:
            logger.warning("report artifact prune unlink failed path=%s", path)
        await coll.delete_one({"_id": doc["_id"]})
        removed += 1
    return removed


async def get_job(job_id: str, tenant_id: str) -> dict[str, Any] | None:
    coll = getattr(database, "report_artifacts_collection", None)
    if coll is None:
        return None
    doc = await coll.find_one({"job_id": job_id, "tenant_id": tenant_id})
    if not doc:
        return None
    doc.pop("_id", None)
    return doc


async def list_jobs(
    *,
    tenant_id: str,
    report_id: str | None = None,
    period: str | None = None,
    artifact_kind: str | None = "report",
    limit: int = 50,
) -> list[dict[str, Any]]:
    coll = getattr(database, "report_artifacts_collection", None)
    if coll is None:
        return []
    q: dict[str, Any] = {"tenant_id": tenant_id}
    if artifact_kind:
        q["artifact_kind"] = artifact_kind
    if report_id:
        q["report_id"] = report_id
    if period:
        q["period"] = period
    out: list[dict[str, Any]] = []
    cursor = coll.find(q).sort("created_at", -1).limit(max(1, min(limit, 200)))
    async for doc in cursor:
        doc.pop("_id", None)
        if isinstance(doc.get("created_at"), datetime):
            doc["created_at"] = doc["created_at"].astimezone(UTC).isoformat()
        out.append(doc)
    return out


async def read_job_bytes(job: dict[str, Any]) -> bytes | None:
    path = job.get("path")
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    return p.read_bytes()
