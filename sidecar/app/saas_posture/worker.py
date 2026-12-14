"""Posture worker — bounded download + scan/chunk; Redis stream or in-process."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from typing import Any

from .. import config
from ..dlp.patterns import scan_text
from . import connector, queue, store
from .connector import feature_enabled, run_inventory_sync
from .graph import GraphDriveItem
from .models import Finding

logger = logging.getLogger(__name__)


def _max_bytes() -> int:
    return int(getattr(config, "SAAS_POSTURE_MAX_SCAN_BYTES", 256_000) or 256_000)


def _allowed_mimes() -> frozenset[str]:
    raw = getattr(config, "SAAS_POSTURE_ALLOWED_MIMES", "") or (
        "text/plain,text/csv,application/json,application/xml,text/html"
    )
    return frozenset(m.strip().lower() for m in str(raw).split(",") if m.strip())


async def scan_chunk_local(*, tenant_id: str, chunk: bytes, url: str | None = None) -> dict[str, Any]:
    """In-process equivalent of /internal/v1/scan/chunk (tests + same-process worker)."""
    text = chunk.decode("utf-8", errors="ignore")
    hits = scan_text(text, tenant_id=tenant_id, max_matches=5)
    if not hits:
        return {"verdict": "allow", "scan_path": "saas_posture_chunk", "hits": []}
    return {
        "verdict": "block",
        "signature_id": hits[0].signature_id,
        "scan_path": "saas_posture_chunk",
        "hits": [h.signature_id for h in hits],
    }


def _severity_for_hits(hits: list[str]) -> str:
    if not hits:
        return "info"
    joined = " ".join(hits).lower()
    if "ssn" in joined or "secret" in joined or "aws" in joined:
        return "high"
    if "email" in joined or "phone" in joined:
        return "medium"
    return "low"


async def process_candidate(tenant_id: str, cand: dict[str, Any]) -> dict[str, Any] | None:
    mime = (cand.get("mime_type") or "").lower()
    allowed = _allowed_mimes()
    if mime and allowed and mime not in allowed:
        return {"skipped": True, "reason": "mime_not_allowed", "item_id": cand.get("item_id")}

    size = int(cand.get("size_bytes") or 0)
    max_b = _max_bytes()
    if size > max_b:
        return {"skipped": True, "reason": "size_cap", "item_id": cand.get("item_id")}

    content: bytes | None = cand.get("_sim_content")
    if content is None and cand.get("content_b64"):
        try:
            content = base64.b64decode(cand["content_b64"])
        except Exception:
            content = None
    if content is None:
        from .graph import build_client

        item = GraphDriveItem(
            item_id=str(cand["item_id"]),
            drive_id=str(cand.get("drive_id") or ""),
            name=str(cand.get("name") or ""),
            path="",
            owner_upn=cand.get("owner_upn"),
            share_scope=str(cand.get("share_scope") or "unknown"),
            size_bytes=size,
            mime_type=mime or None,
            web_url=cand.get("web_url"),
        )
        # Prefer fixture/HTTP client when inventory came from fixture mode (no embedded bytes).
        mode = str(cand.get("graph_mode") or getattr(config, "SAAS_POSTURE_GRAPH_MODE", "sim"))
        client = build_client(sim_mode=(mode == "sim"), material=None, graph_mode=mode)
        content = await client.download_item(item, max_bytes=max_b)
    else:
        content = bytes(content)[:max_b]

    content_hash = hashlib.sha256(content).hexdigest()
    result = await scan_chunk_local(
        tenant_id=tenant_id, chunk=content, url=cand.get("web_url")
    )
    hits = list(result.get("hits") or [])
    if result.get("verdict") != "block" or not hits:
        return {
            "skipped": False,
            "finding": None,
            "item_id": cand.get("item_id"),
            "content_hash": content_hash,
            "verdict": "allow",
        }

    fid = store.new_finding_id()
    kind = str(cand.get("finding_kind") or "external_share_sensitive")
    finding = Finding(
        finding_id=fid,
        tenant_id=tenant_id,
        item_id=str(cand["item_id"]),
        owner_upn=cand.get("owner_upn"),
        share_scope=cand.get("share_scope") or "unknown",  # type: ignore[arg-type]
        severity=_severity_for_hits(hits),  # type: ignore[arg-type]
        signature_ids=hits,
        content_hash=content_hash,
        title=f"Sensitive content in externally shared file: {cand.get('name')}",
        detail=(
            f"finding_kind={kind} share_scope={cand.get('share_scope')} signatures={hits} "
            f"(evidence-light; no excerpt stored). scan_path={result.get('scan_path')}"
        ),
        evidence_mode="light",
    )
    doc = await store.upsert_finding(finding)
    await store.upsert_finding_raw(tenant_id, fid, {"finding_kind": kind})
    doc["finding_kind"] = kind
    return {"skipped": False, "finding": doc, "item_id": cand.get("item_id")}


async def consume_stream_batch(*, consumer: str | None = None, count: int = 10) -> dict[str, Any]:
    """Process up to ``count`` jobs from Redis stream."""
    name = consumer or (getattr(config, "SAAS_POSTURE_CONSUMER_NAME", None) or f"posture-{os.getpid()}")
    jobs = await queue.read_jobs(consumer=str(name), count=count, block_ms=200)
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for msg_id, cand in jobs:
        tid = str(cand.get("tenant_id") or "global")
        out = await process_candidate(tid, cand)
        await queue.ack(msg_id)
        if not out:
            continue
        if out.get("skipped"):
            skipped.append(out)
        elif out.get("finding"):
            findings.append(out["finding"])
    return {
        "processed": len(jobs),
        "findings_created": len(findings),
        "skipped": skipped,
        "findings": findings,
    }


async def posture_worker_loop() -> None:
    """Background loop for posture-worker container."""
    import asyncio

    from .. import database

    consumer = getattr(config, "SAAS_POSTURE_CONSUMER_NAME", None) or f"posture-{os.getpid()}"
    logger.info("saas posture worker loop starting consumer=%s", consumer)
    while True:
        if database.shutdown_event is not None and database.shutdown_event.is_set():
            break
        if not feature_enabled():
            await asyncio.sleep(5)
            continue
        try:
            await consume_stream_batch(consumer=str(consumer), count=5)
        except Exception:
            logger.exception("posture worker batch failed")
        await asyncio.sleep(0.5)


async def run_sync_and_scan(tenant_id: str = "global") -> dict[str, Any]:
    """Full tick: inventory sync → enqueue (or in-process scan) → metadata findings."""
    if not feature_enabled():
        return {"ok": False, "reason": "ff_off"}
    sync = await run_inventory_sync(tenant_id)
    if not sync.get("ok"):
        return sync

    candidates = list(sync.get("scan_candidates") or [])
    doc = await store.get_connector_doc(tenant_id) or {}
    chaos = doc.get("chaos")
    redis_forced_down = chaos == "redis_down"

    enqueue_info: dict[str, Any] = {"enqueued": 0, "redis_ok": False}
    findings: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    if redis_forced_down:
        enqueue_info = {"enqueued": 0, "redis_ok": False, "reason": "chaos_redis_down"}
        # Fall back to in-process so lab still produces findings, but surface degrade.
        await store.upsert_connector(
            tenant_id,
            {"state": "degraded", "reason": "egress_blocked", "last_error": "redis_down chaos"},
        )
        for cand in candidates:
            out = await process_candidate(tenant_id, cand)
            if out and out.get("skipped"):
                skipped.append(out)
            elif out and out.get("finding"):
                findings.append(out["finding"])
    else:
        enqueue_info = await queue.enqueue_candidates(tenant_id, candidates)
        if queue.worker_external() and enqueue_info.get("redis_ok"):
            # External container will consume; optionally drain a few if same process tests
            pass
        else:
            # In-process: process immediately (also drains if Redis enqueued for same consumer)
            if enqueue_info.get("redis_ok"):
                batch = await consume_stream_batch(count=max(len(candidates), 1) or 1)
                findings.extend(batch.get("findings") or [])
                skipped.extend(batch.get("skipped") or [])
            else:
                for cand in candidates:
                    out = await process_candidate(tenant_id, cand)
                    if out and out.get("skipped"):
                        skipped.append(out)
                    elif out and out.get("finding"):
                        findings.append(out["finding"])

    meta = list(sync.get("metadata_findings") or [])
    return {
        "ok": True,
        "upserted": sync.get("upserted"),
        "findings_created": len(findings) + len(meta),
        "content_findings": len(findings),
        "metadata_findings": len(meta),
        "skipped": skipped,
        "findings": findings + meta,
        "enqueue": enqueue_info,
        "status": await connector.status_payload(tenant_id),
    }


def chunk_b64_for_engine(raw: bytes) -> str:
    """Helper for callers that POST to /internal/v1/scan/chunk."""
    return base64.b64encode(raw).decode("ascii")


def remediation_copy(finding: dict[str, Any], *, web_url: str | None = None) -> str:
    """Operator copy-paste guidance — no Graph write."""
    kind = finding.get("finding_kind") or "external_share_sensitive"
    link = web_url or ""
    return (
        f"[Amastan SaaS Data Posture — advisory only, no auto-revoke]\n"
        f"Finding: {finding.get('title')}\n"
        f"Kind: {kind}\n"
        f"Owner: {finding.get('owner_upn') or 'unknown'}\n"
        f"Share scope: {finding.get('share_scope')}\n"
        f"Signatures: {', '.join(finding.get('signature_ids') or [])}\n"
        f"M365 link: {link or '(open SharePoint/OneDrive admin center)'}\n"
        f"Suggested: review sharing link in Microsoft 365 and revoke manually if appropriate.\n"
        f"Not full SaaS API CASB. Not Microsoft Purview. Not CASB-lite decide()."
    )
