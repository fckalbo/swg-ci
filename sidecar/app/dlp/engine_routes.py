"""Phase B frozen internal API for dlp-engine (compose-only)."""

from __future__ import annotations

import base64
import time
from typing import Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from .. import config, database
from .engine_auth import require_internal_token
from .patterns import scan_text
from .policy import get_policy
from .sensitivity import classify_sensitivity

router = APIRouter(prefix="/internal/v1", dependencies=[Depends(require_internal_token)])


class ScanChunkBody(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=128)
    user_id: str | None = None
    chunk_b64: str = Field(..., min_length=1)
    url: str | None = None
    method: str = "POST"
    offset: int = 0


class ScanStreamBody(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=128)
    text: str = Field(..., min_length=0, max_length=2_000_000)


class EndpointEvent(BaseModel):
    correlation_id: str = Field(..., min_length=8, max_length=128)
    path: str = ""
    file_hash: str | None = None
    dest_class: str = "usb"
    action: str = "copy"
    local_user: str | None = None
    content_hit: str | None = None


class EndpointBatchBody(BaseModel):
    tenant_id: str = Field(..., min_length=1, max_length=128)
    device_id: str | None = None
    events: list[EndpointEvent] = Field(..., min_length=1, max_length=100)
    license_features: list[str] = Field(default_factory=list)


@router.post("/scan/chunk")
async def scan_chunk(body: ScanChunkBody) -> dict[str, Any]:
    """Pattern-scan one tap/admin chunk (off hot-path caller)."""
    t0 = time.perf_counter()
    try:
        raw = base64.b64decode(body.chunk_b64.strip(), validate=True)
    except Exception:
        return {"verdict": "allow", "reason": "invalid_chunk_b64", "scan_path": "engine_chunk"}
    text = raw.decode("utf-8", errors="ignore")
    hits = scan_text(text, tenant_id=body.tenant_id, max_matches=5)
    ms = int((time.perf_counter() - t0) * 1000)
    if not hits:
        return {"verdict": "allow", "scan_path": "engine_chunk", "scan_duration_ms": ms, "hits": []}
    top = hits[0]
    return {
        "verdict": "block",
        "signature_id": top.signature_id,
        "scan_path": "engine_chunk",
        "scan_duration_ms": ms,
        "hits": [h.signature_id for h in hits],
    }


@router.post("/scan/stream")
async def scan_stream(body: ScanStreamBody) -> dict[str, Any]:
    """Streaming/admin classify helper (not Wasm /classify/fast)."""
    t0 = time.perf_counter()
    hits = scan_text(body.text or "", tenant_id=body.tenant_id, max_matches=10)
    ms = int((time.perf_counter() - t0) * 1000)
    return {
        "verdict": "block" if hits else "allow",
        "scan_path": "engine_stream",
        "scan_duration_ms": ms,
        "hits": [h.signature_id for h in hits],
    }


@router.post("/decide/endpoint-batch")
async def decide_endpoint_batch(body: EndpointBatchBody) -> dict[str, Any]:
    """Endpoint event batch → decisions[] (mirrors pilot decide matrix)."""
    from . import policy as policy_mod

    policy = await policy_mod.get_policy(body.tenant_id)
    matrix = (policy.get("sensitivity_actions") or {}) if isinstance(policy, dict) else {}
    decisions: list[dict[str, Any]] = []
    for ev in body.events:
        text_hint = f"{ev.path} {ev.content_hit or ''}"
        sens = classify_sensitivity(
            text=text_hint,
            markers=list(policy.get("company_markers") or []) if isinstance(policy, dict) else [],
            signature_ids=[ev.content_hit] if ev.content_hit else [],
        )
        cls = sens.sensitivity_class or "Public"
        channel = "endpoint"
        action = "allow"
        ch_map = matrix.get(cls) if isinstance(matrix, dict) else None
        if isinstance(ch_map, dict):
            action = str(ch_map.get(channel) or ch_map.get("endpoint") or "allow").lower()
        verdict: Literal["allow", "block"] = "block" if action == "block" else "allow"
        decisions.append(
            {
                "correlation_id": ev.correlation_id,
                "verdict": verdict,
                "policy_action": action,
                "sensitivity_class": cls,
                "scan_path": "engine_endpoint",
            }
        )
    return {"accepted": len(body.events), "decisions": decisions}


@router.get("/policy/{tenant_id}")
async def read_policy(tenant_id: str) -> dict[str, Any]:
    policy = await get_policy(tenant_id)
    return {"tenant_id": tenant_id, "policy": policy, "version": (policy or {}).get("version")}
