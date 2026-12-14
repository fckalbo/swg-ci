"""Tenant document fingerprint library (exact SHA-256 + optional similarity)."""

from __future__ import annotations

import hashlib
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from .. import database
from .sensitivity import SensitivityClass


def _coll():
    return database.authenticated_collection("dlp_fingerprints")


def sha256_hex(blob: bytes) -> str:
    return hashlib.sha256(blob or b"").hexdigest()


def similarity_hash(blob: bytes) -> str:
    """Lightweight rolling fingerprint for near-duplicate detection (not cryptographic)."""
    if not blob:
        return "0" * 16
    # Sample windows for a stable-ish sketch without external deps (ssdeep/TLSH).
    step = max(1, len(blob) // 32)
    acc = 0
    for i in range(0, len(blob), step):
        window = blob[i : i + 64]
        acc ^= int.from_bytes(hashlib.blake2b(window, digest_size=8).digest(), "big")
    return f"{acc:016x}"


async def add_fingerprint(
    *,
    tenant_id: str,
    file_hash: str,
    sensitivity_class: SensitivityClass = "Confidential",
    name: str = "",
    similarity: str | None = None,
    created_by: str = "admin",
) -> dict[str, Any]:
    coll = _coll()
    if coll is None:
        raise RuntimeError("MongoDB not available")
    fp_id = f"fp-{uuid.uuid4().hex[:12]}"
    doc = {
        "fingerprint_id": fp_id,
        "tenant_id": tenant_id,
        "file_hash": file_hash.lower().strip(),
        "similarity_hash": (similarity or "").lower() or None,
        "sensitivity_class": sensitivity_class,
        "name": (name or "")[:256],
        "created_by": created_by,
        "created_at": datetime.now(UTC),
        "active": True,
        "ts": time.time(),
    }
    await coll.update_one(
        {"tenant_id": tenant_id, "file_hash": doc["file_hash"]},
        {"$set": doc},
        upsert=True,
    )
    return {
        "fingerprint_id": fp_id,
        "tenant_id": tenant_id,
        "file_hash": doc["file_hash"],
        "sensitivity_class": sensitivity_class,
        "name": doc["name"],
    }


async def list_fingerprints(tenant_id: str) -> list[dict[str, Any]]:
    coll = _coll()
    if coll is None:
        return []
    out: list[dict[str, Any]] = []
    async for doc in coll.find({"tenant_id": tenant_id, "active": True}).limit(1000):
        out.append(
            {
                "fingerprint_id": doc.get("fingerprint_id"),
                "file_hash": doc.get("file_hash"),
                "similarity_hash": doc.get("similarity_hash"),
                "sensitivity_class": doc.get("sensitivity_class"),
                "name": doc.get("name"),
            }
        )
    return out


async def match_fingerprint(
    *,
    tenant_id: str,
    file_hash: str | None,
    similarity: str | None = None,
) -> dict[str, Any] | None:
    coll = _coll()
    if coll is None:
        return None
    if file_hash:
        doc = await coll.find_one(
            {"tenant_id": tenant_id, "file_hash": file_hash.lower().strip(), "active": True}
        )
        if doc:
            return {
                "fingerprint_id": doc.get("fingerprint_id"),
                "sensitivity_class": doc.get("sensitivity_class") or "Confidential",
                "signal": f"fingerprint:exact:{doc.get('file_hash')}",
                "match": "exact",
            }
    if similarity:
        doc = await coll.find_one(
            {
                "tenant_id": tenant_id,
                "similarity_hash": similarity.lower().strip(),
                "active": True,
            }
        )
        if doc:
            return {
                "fingerprint_id": doc.get("fingerprint_id"),
                "sensitivity_class": doc.get("sensitivity_class") or "Confidential",
                "signal": f"fingerprint:similar:{doc.get('similarity_hash')}",
                "match": "similar",
            }
    return None


async def delete_fingerprint(*, tenant_id: str, fingerprint_id: str) -> bool:
    coll = _coll()
    if coll is None:
        return False
    res = await coll.update_one(
        {"tenant_id": tenant_id, "fingerprint_id": fingerprint_id},
        {"$set": {"active": False}},
    )
    return bool(res.modified_count)
