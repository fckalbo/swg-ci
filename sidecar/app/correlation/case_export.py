"""PR13 — single-case evidence ZIP (not SIEM, not HSM)."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import config, database
from . import store


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def build_case_bundle(
    *,
    case_id: str,
    tenant_id: str = "global",
    created_by: str = "admin",
) -> dict[str, Any]:
    """Write a one-case ZIP under AUDIT_BUNDLE_DIR/cases/; return metadata."""
    doc = await store.get_case(case_id, tenant_id=tenant_id)
    if doc is None:
        raise LookupError("case_not_found")

    ser = store.serialize_case(doc)
    root = Path((config.AUDIT_BUNDLE_DIR or "/data/audit-bundles").strip() or "/data/audit-bundles")
    out_dir = root / "cases"
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    safe_id = (case_id or "unknown")[:24]
    filename = f"amastan-case-{safe_id}-{stamp}.zip"
    path = out_dir / filename

    honesty = (
        "Single-case evidence summary — hashes and timeline only. "
        "Not a SIEM export, not WORM storage, and not an HSM/CA-signed auditor file. "
        "Lab signature marker only."
    )
    summary: dict[str, Any] = {
        "product": "Amastan AI-SWG",
        "bundle_kind": "case_evidence",
        "assembly": "v1",
        "tenant_id": (tenant_id or "global").strip() or "global",
        "case_id": case_id,
        "created_at": now.isoformat(),
        "created_by": created_by,
        "honesty": honesty,
        "case": ser,
        "counts": {
            "timeline": len(ser.get("timeline") or []),
            "files": len(ser.get("files") or []),
            "hosts": len(ser.get("hosts") or []),
            "sources": len(ser.get("sources") or []),
        },
    }
    readme = (
        "Amastan AI-SWG case evidence bundle (PR13).\n"
        "Contains summary.json with investigation_cases projection only.\n"
        "No private keys, JWTs, or raw file bytes.\n"
        "Not a SIEM replacement. Not HSM-signed.\n"
    )
    summary_bytes = json.dumps(summary, indent=2, default=str).encode()
    readme_bytes = readme.encode()
    manifest = {
        "files": ["summary.json", "README.txt"],
        "created_at": now.isoformat(),
        "case_id": case_id,
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("summary.json", summary_bytes)
        zf.writestr("manifest.json", manifest_bytes)
        zf.writestr("README.txt", readme_bytes)
    blob = buf.getvalue()
    digest = _sha256_bytes(blob)
    sig = _sha256_bytes((digest + "|amastan-lab-case").encode())
    path.write_bytes(blob)

    meta = {
        "filename": filename,
        "path": str(path),
        "sha256": digest,
        "signature": sig,
        "signature_alg": "sha256-lab-marker",
        "size_bytes": len(blob),
        "tenant_id": tenant_id,
        "case_id": case_id,
        "created_at": now,
        "created_by": created_by,
        "honesty": honesty,
        "bundle_kind": "case_evidence",
    }
    coll = database.audit_bundles_collection
    if coll is not None:
        await coll.insert_one({**meta})
    return {
        "filename": filename,
        "sha256": digest,
        "signature": sig,
        "signature_alg": "sha256-lab-marker",
        "size_bytes": len(blob),
        "case_id": case_id,
        "honesty": honesty,
        "counts": summary["counts"],
    }
