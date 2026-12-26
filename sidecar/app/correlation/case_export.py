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
from ..m3.audit_bundle import CHECK_ALG, CHECK_VALUE_LINE
from . import store

# W10 A10: format 2 carries check_value + check_alg (format 1 had a salted "signature" and no version).
FORMAT_VERSION = 2


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def build_case_bundle(
    *,
    case_id: str,
    tenant_id: str = "global",
    created_by: str = "admin",
) -> dict[str, Any]:
    """Write a one-case ZIP under AUDIT_BUNDLE_DIR/cases/; return metadata and the ZIP bytes (``zip_bytes``)."""
    doc = await store.get_case(case_id, tenant_id=tenant_id)
    if doc is None:
        raise LookupError("case_not_found")

    ser = store.serialize_case(doc)
    root = Path((config.AUDIT_BUNDLE_DIR or "/data/audit-bundles").strip() or "/data/audit-bundles")
    out_dir = root / "cases"
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    # The stored id, never the raw path value: the file name goes into a Content-Disposition header.
    safe_id = str(doc.get("_id") or "unknown")[:24]
    filename = f"amastan-case-{safe_id}-{stamp}.zip"
    path = out_dir / filename

    honesty = (
        "Single-case evidence summary — hashes and timeline only. "
        "Not a SIEM export, not WORM storage, and not an HSM/CA-signed auditor file. "
        f"{CHECK_VALUE_LINE}"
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
        f"{CHECK_VALUE_LINE}\n"
        "Not a SIEM replacement. Not HSM-signed.\n"
    )
    summary_bytes = json.dumps(summary, indent=2, default=str).encode()
    readme_bytes = readme.encode()
    manifest = {
        "files": ["summary.json", "README.txt"],
        "created_at": now.isoformat(),
        "case_id": case_id,
        "format_version": FORMAT_VERSION,
        "check_alg": CHECK_ALG,
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("summary.json", summary_bytes)
        zf.writestr("manifest.json", manifest_bytes)
        zf.writestr("README.txt", readme_bytes)
    blob = buf.getvalue()
    # Check value = SHA-256 of the ZIP's bytes. It signs nothing (decision 10).
    digest = _sha256_bytes(blob)
    path.write_bytes(blob)

    meta = {
        "filename": filename,
        "path": str(path),
        "sha256": digest,
        "check_value": digest,
        "check_alg": CHECK_ALG,
        "format_version": FORMAT_VERSION,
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
        "check_value": digest,
        "check_alg": CHECK_ALG,
        "format_version": FORMAT_VERSION,
        "size_bytes": len(blob),
        "case_id": case_id,
        "honesty": honesty,
        "counts": summary["counts"],
        "zip_bytes": blob,
    }
