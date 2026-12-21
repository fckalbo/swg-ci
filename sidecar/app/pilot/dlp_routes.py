"""Pilot endpoint DLP ingest: visibility events, policy pull, justify/enforce."""

from __future__ import annotations

import logging
import unicodedata
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from ..dlp import fingerprints as fp_mod
from ..dlp import policy as policy_mod
from ..dlp import ueba as ueba_mod
from ..dlp.engine_client import engine_decide_endpoint_batch, engine_enabled
from ..dlp.sensitivity import classify_sensitivity
from ..dlp.verdict import settle_dlp_event
from ..dlp.watermark import build_watermark_stamp, encrypt_to_usb_container_stub
from ..licensing.schema import Feature
from ..licensing.store import get_active_lic_id, resolve_license_context
from .routes import get_pilot_device

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/pilot/dlp", tags=["pilot-dlp"])


MAX_JUSTIFICATION_CHARS = 500


def clean_justification(text: str) -> str:
    """The agent's rule (pilot-connector decision.SanitizeJustification), again on the appliance.

    An old or hostile agent can post anything: drop control, format (bidi overrides, zero-width)
    and surrogate characters, fold whitespace runs (newlines, tabs) into one space, trim, and cap
    at 500 characters.
    """
    out: list[str] = []
    pending_space = False
    for ch in text:
        if ch == "\ufffd":
            continue
        if ch.isspace():
            pending_space = bool(out)
            continue
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs"):
            continue
        if pending_space:
            if len(out) + 1 >= MAX_JUSTIFICATION_CHARS:
                break
            out.append(" ")
            pending_space = False
        if len(out) >= MAX_JUSTIFICATION_CHARS:
            break
        out.append(ch)
    return "".join(out)


class EndpointDlpEvent(BaseModel):
    correlation_id: str | None = Field(None, max_length=128)
    path: str = Field(..., min_length=1, max_length=1024)
    file_name: str | None = Field(None, max_length=512)
    file_hash: str | None = Field(None, max_length=128)
    file_size: int | None = Field(None, ge=0)
    mime: str | None = Field(None, max_length=128)
    dest_class: Literal[
        "usb",
        "network_share",
        "sync_folder",
        "burn",
        "print",
        "clipboard",
        "email_client",
        "bluetooth",
        "rdp_clipboard",
        "screenshot",
        "restricted_app",
        "browser_upload",
        "other",
    ] = "usb"
    offline_buffered: bool | None = None
    os: str | None = Field(None, max_length=64)
    content_hit: str | None = Field(None, max_length=128)
    dest_label: str | None = Field(None, max_length=256)
    action: Literal["copy", "move", "write", "open", "mount", "unmount"] = "copy"
    occurred_at: str | None = Field(None, max_length=64)
    local_user: str | None = Field(None, max_length=256)
    label: str | None = Field(None, max_length=128)
    justification: str | None = Field(None, max_length=512)

    @field_validator("justification", mode="before")
    @classmethod
    def _clean_justification(cls, value: object) -> object:
        if isinstance(value, str):
            return clean_justification(value) or None
        return value


class EndpointDlpBatch(BaseModel):
    events: list[EndpointDlpEvent] = Field(..., min_length=1, max_length=100)


class JustifyBody(BaseModel):
    correlation_id: str = Field(..., min_length=8, max_length=128)
    # Optional: older agents omit path (Wave 1b compat — do not 422).
    path: str = Field(default="", max_length=1024)
    file_hash: str | None = None
    dest_class: str = "usb"
    justification: str = Field(..., min_length=3, max_length=512)
    sensitivity_class: str | None = None

    @field_validator("justification", mode="before")
    @classmethod
    def _clean_justification(cls, value: object) -> object:
        # Cleaned before the 3..512 bounds: a reason that is only control characters is refused.
        return clean_justification(value) if isinstance(value, str) else value



@router.get("/policy")
async def pilot_dlp_policy(
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, Any]:
    """Return endpoint DLP policy snapshot for the pilot agent."""
    ctx = await resolve_license_context()
    visibility = ctx.has_feature(Feature.DLP_ENDPOINT_VISIBILITY) or ctx.has_feature(Feature.DLP_SCANNING)
    enforce = ctx.has_feature(Feature.DLP_ENDPOINT_ENFORCE)
    if not visibility:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FEATURE_REQUIRED", "required_feature": Feature.DLP_ENDPOINT_VISIBILITY.value},
        )
    tenant_id = device["tenant_id"]
    policy = await policy_mod.get_policy(tenant_id)
    policy = dict(policy)
    policy.setdefault("endpoint", {})
    policy["endpoint"]["visibility"] = True
    policy["endpoint"]["enforce"] = bool(enforce and policy.get("endpoint", {}).get("enforce", True))
    policy["license"] = {
        "dlp_endpoint_visibility": visibility,
        "dlp_endpoint_enforce": enforce,
    }
    return policy


async def _local_decide_endpoint_batch(
    *,
    body: EndpointDlpBatch,
    device: dict[str, Any],
    ctx: Any,
    tenant_id: str,
    device_id: str,
    lic_id: str,
    decide_source: str = "local",
) -> dict[str, Any]:
    """Sidecar-local endpoint decide + settle (fail-open path when engine is down)."""
    policy = await policy_mod.get_policy(tenant_id)
    markers = list(policy.get("company_markers") or [])
    accepted = 0
    decisions: list[dict[str, Any]] = []

    for ev in body.events:
        corr = (ev.correlation_id or "").strip() or f"ep-{uuid.uuid4().hex}"
        file_name = ev.file_name or ev.path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        fp_hit = await fp_mod.match_fingerprint(
            tenant_id=tenant_id,
            file_hash=ev.file_hash,
        )
        sens = classify_sensitivity(
            text="",
            label=ev.label,
            markers=markers,
            path=ev.path,
            fingerprint_class=fp_hit["sensitivity_class"] if fp_hit else None,
            fingerprint_signal=fp_hit["signal"] if fp_hit else None,
        )
        action = policy_mod.action_for(
            policy,
            sensitivity_class=sens.sensitivity_class,
            channel="endpoint",
        )
        enforce = ctx.has_feature(Feature.DLP_ENDPOINT_ENFORCE) and bool(
            policy.get("endpoint", {}).get("enforce")
        )
        verdict = "ALLOW"
        risk = "log"
        if enforce and action == "block":
            verdict = "BLOCK"
            risk = "block"
        elif action in ("justify", "encrypt", "log"):
            risk = action if action != "encrypt" else "encrypt"

        base_sev = "high" if sens.sensitivity_class in ("Confidential", "Restricted") else "medium"
        severity, ueba_reasons = await ueba_mod.boost_severity(
            tenant_id=tenant_id,
            user_id=ev.local_user or device_id,
            channel="endpoint",
            dest_class=ev.dest_class,
            sensitivity_class=sens.sensitivity_class,
            base_severity=base_sev,
        )

        try:
            await settle_dlp_event(
                correlation_id=corr,
                tenant_id=tenant_id,
                lic_id=lic_id,
                user_id=ev.local_user or device_id,
                channel="endpoint",
                verdict=verdict,
                triggered_rule=sens.signals[0] if sens.signals else "endpoint_transfer",
                risk_action=risk,
                filename_meta=file_name,
                dest_host=ev.dest_label,
                content_length=int(ev.file_size or 0),
                match_count=1 if sens.sensitivity_class != "Public" else 0,
                scan_path="endpoint",
                file_hash=ev.file_hash,
                file_size=ev.file_size,
                dest_class=ev.dest_class,
                dest_label=ev.dest_label,
                sensitivity_class=sens.sensitivity_class,
                sensitivity_signals=sens.signals,
                device_id=device_id,
                action=ev.action,
                justification=ev.justification,
                severity=severity,
                extra={
                    "ueba_reasons": ueba_reasons,
                    "occurred_at": ev.occurred_at or datetime.now(UTC).isoformat(),
                    "mime": ev.mime,
                    "policy_action": action,
                    "offline_buffered": bool(ev.offline_buffered),
                    "os": ev.os,
                    "content_hit": ev.content_hit,
                    "decide_source": decide_source,
                },
            )
            accepted += 1
        except Exception as exc:
            # Unique correlation_id retries from offline spool — treat as accepted.
            if "duplicate key" in str(exc).lower() or "E11000" in str(exc):
                accepted += 1
            else:
                logger.exception("endpoint dlp settle failed corr=%s", corr)
                continue

        decision: dict[str, Any] = {
            "correlation_id": corr,
            "verdict": verdict.lower(),
            "policy_action": action,
            "sensitivity_class": sens.sensitivity_class,
            "severity": severity,
            "signals": sens.signals,
            "decide_source": decide_source,
        }
        if enforce and action == "encrypt":
            decision["encrypt"] = encrypt_to_usb_container_stub(
                file_name=file_name,
                file_hash=ev.file_hash or "",
                user_id=ev.local_user or device_id,
            )
        if policy.get("endpoint", {}).get("watermark_outbound"):
            decision["watermark"] = build_watermark_stamp(
                user_id=ev.local_user or device_id,
                device_id=device_id,
                tenant_id=tenant_id,
                sensitivity_class=sens.sensitivity_class,
            )
        decisions.append(decision)

    return {"accepted": accepted, "decisions": decisions}


async def _settle_from_engine_decisions(
    *,
    body: EndpointDlpBatch,
    device: dict[str, Any],
    tenant_id: str,
    device_id: str,
    lic_id: str,
    engine_out: dict[str, Any],
) -> dict[str, Any]:
    """Apply engine decisions[] then settle ledger rows (sidecar remains facade)."""
    by_corr: dict[str, dict[str, Any]] = {}
    for d in engine_out.get("decisions") or []:
        if isinstance(d, dict) and d.get("correlation_id"):
            by_corr[str(d["correlation_id"])] = d

    accepted = 0
    decisions: list[dict[str, Any]] = []
    for ev in body.events:
        corr = (ev.correlation_id or "").strip() or f"ep-{uuid.uuid4().hex}"
        file_name = ev.file_name or ev.path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        eng = by_corr.get(corr) or {}
        action = str(eng.get("policy_action") or "log").lower()
        verdict_l = str(eng.get("verdict") or "allow").lower()
        verdict = "BLOCK" if verdict_l == "block" else "ALLOW"
        risk = "block" if verdict == "BLOCK" else (action if action in ("justify", "encrypt", "log") else "log")
        sens_class = str(eng.get("sensitivity_class") or "Public")
        try:
            await settle_dlp_event(
                correlation_id=corr,
                tenant_id=tenant_id,
                lic_id=lic_id,
                user_id=ev.local_user or device_id,
                channel="endpoint",
                verdict=verdict,
                triggered_rule="endpoint_transfer",
                risk_action=risk,
                filename_meta=file_name,
                dest_host=ev.dest_label,
                content_length=int(ev.file_size or 0),
                match_count=1 if sens_class != "Public" else 0,
                scan_path="engine_endpoint",
                file_hash=ev.file_hash,
                file_size=ev.file_size,
                dest_class=ev.dest_class,
                dest_label=ev.dest_label,
                sensitivity_class=sens_class,
                device_id=device_id,
                action=ev.action,
                justification=ev.justification,
                severity="medium",
                extra={
                    "occurred_at": ev.occurred_at or datetime.now(UTC).isoformat(),
                    "mime": ev.mime,
                    "policy_action": action,
                    "offline_buffered": bool(ev.offline_buffered),
                    "os": ev.os,
                    "content_hit": ev.content_hit,
                    "decide_source": "engine",
                },
            )
            accepted += 1
        except Exception as exc:
            if "duplicate key" in str(exc).lower() or "E11000" in str(exc):
                accepted += 1
            else:
                logger.exception("engine endpoint settle failed corr=%s", corr)
                continue
        decisions.append(
            {
                "correlation_id": corr,
                "verdict": verdict_l,
                "policy_action": action,
                "sensitivity_class": sens_class,
                "scan_path": "engine_endpoint",
                "decide_source": "engine",
            }
        )
    return {"accepted": accepted, "decisions": decisions}


@router.post("/events")
async def pilot_dlp_events(
    body: EndpointDlpBatch,
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, Any]:
    """Ingest offline-buffered endpoint DLP visibility events into ``dlp_events``.

    Phase B incremental steal: when ``DLP_ENGINE_URL`` is set, ask dlp-engine for
    decisions[]; on failure fail open to local decide. ``/classify/fast`` stays local.
    """
    ctx = await resolve_license_context()
    if not (
        ctx.has_feature(Feature.DLP_ENDPOINT_VISIBILITY)
        or ctx.has_feature(Feature.DLP_SCANNING)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FEATURE_REQUIRED", "required_feature": Feature.DLP_ENDPOINT_VISIBILITY.value},
        )

    tenant_id = device["tenant_id"]
    device_id = device["device_id"]
    lic_id = await get_active_lic_id() or "open-core"

    if engine_enabled():
        # Stamp missing correlation ids so engine + settle share the same keys.
        stamped: list[EndpointDlpEvent] = []
        engine_events: list[dict[str, Any]] = []
        for ev in body.events:
            corr = (ev.correlation_id or "").strip() or f"ep-{uuid.uuid4().hex}"
            stamped.append(ev.model_copy(update={"correlation_id": corr}))
            engine_events.append(
                {
                    "correlation_id": corr,
                    "path": ev.path,
                    "file_hash": ev.file_hash,
                    "dest_class": ev.dest_class,
                    "action": ev.action,
                    "local_user": ev.local_user,
                    "content_hit": ev.content_hit,
                }
            )
        body = EndpointDlpBatch(events=stamped)
        feats: list[str] = []
        try:
            payload = getattr(ctx, "payload", None)
            feats = list(getattr(payload, "enabled_features", None) or [])
        except Exception:
            feats = []
        engine_out = await engine_decide_endpoint_batch(
            tenant_id=tenant_id,
            device_id=device_id,
            events=engine_events,
            license_features=feats,
        )
        if engine_out and isinstance(engine_out.get("decisions"), list):
            return await _settle_from_engine_decisions(
                body=body,
                device=device,
                tenant_id=tenant_id,
                device_id=device_id,
                lic_id=lic_id,
                engine_out=engine_out,
            )
        # Fail open to local decide when engine is down or returns junk.
        return await _local_decide_endpoint_batch(
            body=body,
            device=device,
            ctx=ctx,
            tenant_id=tenant_id,
            device_id=device_id,
            lic_id=lic_id,
            decide_source="local_fallback",
        )

    return await _local_decide_endpoint_batch(
        body=body,
        device=device,
        ctx=ctx,
        tenant_id=tenant_id,
        device_id=device_id,
        lic_id=lic_id,
        decide_source="local",
    )


@router.post("/justify")
async def pilot_dlp_justify(
    body: JustifyBody,
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, Any]:
    """Record user justification for a Confidential/Restricted local transfer."""
    ctx = await resolve_license_context()
    if not ctx.has_feature(Feature.DLP_ENDPOINT_ENFORCE):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FEATURE_REQUIRED", "required_feature": Feature.DLP_ENDPOINT_ENFORCE.value},
        )
    lic_id = await get_active_lic_id() or "open-core"
    corr = f"{body.correlation_id}-justify-{uuid.uuid4().hex[:8]}"
    path = (body.path or "").strip()
    filename_meta = (
        path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] if path else body.correlation_id
    )
    await settle_dlp_event(
        correlation_id=corr,
        tenant_id=device["tenant_id"],
        lic_id=lic_id,
        user_id=device["device_id"],
        channel="endpoint",
        verdict="ALLOW",
        triggered_rule="endpoint_justified",
        risk_action="justify",
        filename_meta=filename_meta,
        file_hash=body.file_hash,
        dest_class=body.dest_class,
        sensitivity_class=body.sensitivity_class or "Confidential",
        device_id=device["device_id"],
        action="copy",
        justification=body.justification,
        severity="medium",
        scan_path="endpoint_justify",
    )
    return {"status": "recorded", "correlation_id": corr, "parent_correlation_id": body.correlation_id}


class DecisionOutcome(BaseModel):
    correlation_id: str = Field(..., min_length=8, max_length=128)
    local_action: Literal["blocked", "allowed", "justified", "spooled"] = "allowed"
    inline: bool = False
    error: str | None = Field(None, max_length=512)


class DecisionOutcomesBody(BaseModel):
    outcomes: list[DecisionOutcome] = Field(..., min_length=1, max_length=100)


@router.post("/decision-outcomes")
async def pilot_dlp_decision_outcomes(
    body: DecisionOutcomesBody,
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, Any]:
    """Optional ingest of local enforce results (Wave 1+)."""
    from .. import database
    from ..util.timezone import utc_now

    coll = database.authenticated_collection("pilot_dlp_decision_outcomes")
    accepted = 0
    if coll is not None:
        now = utc_now()
        docs = [
            {
                "correlation_id": o.correlation_id,
                "local_action": o.local_action,
                "inline": o.inline,
                "error": o.error or "",
                "device_id": device["device_id"],
                "tenant_id": device["tenant_id"],
                "recorded_at": now,
            }
            for o in body.outcomes
        ]
        try:
            await coll.insert_many(docs, ordered=False)
            accepted = len(docs)
        except Exception:
            logger.debug("decision-outcomes insert partial/failed", exc_info=True)
            accepted = len(docs)
    else:
        accepted = len(body.outcomes)
    return {"accepted": accepted}
