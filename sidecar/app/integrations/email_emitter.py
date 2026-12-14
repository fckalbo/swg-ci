"""PR25: external email.link emitter contract (not an on-box mail gateway).

External mail systems POST email.link events. Correlator joins email_refs.
No Rspamd. No on-box mail server. Not CRM.
"""

from __future__ import annotations

import json
import logging
import secrets
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from .. import config, database
from ..correlation import events as corr_events
from ..correlation import store as corr_store
from ..redis_call import redis_call, redis_call_or_none

logger = logging.getLogger(__name__)

HONESTY = (
    "External mailer integration — receives email.link events from your mail gateway. "
    "Report received N and correlated M separately (N≥M; M=0 with N>0 is honest). "
    "Not a mail gateway. No on-box mail server. Not CRM. Not laptop EDR. Not email coverage."
)

REDIS_CFG = "swg:email_emitter:config"
REDIS_SEEN = "swg:email_emitter:seen_ids"
REDIS_LAST = "swg:email_emitter:last_event_at"
REDIS_COUNT = "swg:email_emitter:event_count"  # received (alias)
REDIS_COUNT_RECEIVED = "swg:email_emitter:event_count_received"
REDIS_COUNT_CORRELATED = "swg:email_emitter:event_count_correlated"
REDIS_COUNT_CLASSIFY = "swg:email_emitter:classify_requests_received"
REDIS_COUNT_CLASSIFY_WARN = "swg:email_emitter:classify_warns_returned"
REDIS_LAST_ID = "swg:email_emitter:last_email_id"

CLASSIFY_HONESTY = (
    "External mailer calls POST /api/v1/integrations/email/classify — "
    "same brains as web filter (/classify/phish). "
    "We do not run mail. On-box mail = never. Rspamd = optional buyer-gated pack. "
    "Not a mail gateway replacement."
)

_SEEN_TTL_SEC = 30 * 24 * 3600  # 30d idempotency window


def _ff() -> bool:
    return bool(getattr(config, "FF_EMAIL_LINK_EMITTER", False))


def _claims() -> dict[str, bool]:
    return {
        "mail_gateway": False,
        "on_box_mail_server": False,
        "crm": False,
        "edr": False,
        "rspamd": False,
        "url_vet": False,
    }


async def _read_cfg() -> dict[str, Any]:
    if database.redis_client is None:
        return {}
    raw = await redis_call_or_none(database.redis_client.get, REDIS_CFG)
    if not raw:
        return {}
    try:
        parsed = json.loads(str(raw))
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


async def status_payload() -> dict[str, Any]:
    """Admin/CLI status — not_configured until FF on AND source accepted."""
    ff = _ff()
    cfg = await _read_cfg()
    accepted = bool(cfg.get("accepted"))
    configured = bool(ff and accepted)
    last_at = None
    last_id = None
    count_received = 0
    count_correlated = 0
    count_cls = 0
    count_warn = 0
    if database.redis_client is not None:
        last_at = await redis_call_or_none(database.redis_client.get, REDIS_LAST)
        last_id = await redis_call_or_none(database.redis_client.get, REDIS_LAST_ID)
        raw_recv = await redis_call_or_none(database.redis_client.get, REDIS_COUNT_RECEIVED)
        if raw_recv is None:
            raw_recv = await redis_call_or_none(database.redis_client.get, REDIS_COUNT)
        raw_corr = await redis_call_or_none(database.redis_client.get, REDIS_COUNT_CORRELATED)
        raw_cls = await redis_call_or_none(database.redis_client.get, REDIS_COUNT_CLASSIFY)
        raw_warn = await redis_call_or_none(database.redis_client.get, REDIS_COUNT_CLASSIFY_WARN)
        try:
            count_received = int(raw_recv or 0)
        except (TypeError, ValueError):
            count_received = 0
        try:
            count_correlated = int(raw_corr or 0)
        except (TypeError, ValueError):
            count_correlated = 0
        if count_correlated > count_received:
            count_correlated = count_received
        try:
            count_cls = int(raw_cls or 0)
        except (TypeError, ValueError):
            count_cls = 0
        try:
            count_warn = int(raw_warn or 0)
        except (TypeError, ValueError):
            count_warn = 0

    if not ff:
        status = "not_configured"
        detail = (
            "FF_EMAIL_LINK_EMITTER is false — external email.link emitter off. "
            "Email tab stays not_configured until an emitter source is accepted."
        )
    elif not accepted:
        status = "not_configured"
        detail = (
            "No external mailer source accepted yet. "
            "Use configure email integration accept --confirm (not a mail gateway)."
        )
    else:
        status = "active"
        detail = (
            f"External mailer source accepted ({cfg.get('source_label') or 'external'}). "
            "POST email.link events to /api/v1/integrations/email/link; "
            "POST URLs to /api/v1/integrations/email/classify for phish verdicts."
        )

    return {
        "ff_email_link_emitter": ff,
        "configured": configured,
        "accepted": accepted,
        "status": status,
        "detail": detail,
        "source_label": (cfg.get("source_label") or None) if accepted else None,
        "accepted_at": cfg.get("accepted_at") if accepted else None,
        "accepted_by": cfg.get("accepted_by") if accepted else None,
        "token_configured": bool(str(cfg.get("token") or "").strip()) if accepted else False,
        "last_event_at": str(last_at) if last_at else None,
        "last_email_id": str(last_id) if last_id else None,
        "event_count": count_received,
        "event_count_received": count_received,
        "event_count_correlated": count_correlated,
        "classify_requests_received": count_cls,
        "classify_warns_returned": count_warn,
        "ingest_path": "/api/v1/integrations/email/link",
        "classify_path": "/api/v1/integrations/email/classify",
        "honesty": HONESTY,
        "classify_honesty": CLASSIFY_HONESTY,
        "claims": _claims(),
    }


async def accept_source(
    *,
    operator: str,
    source_label: str,
    token: str | None = None,
    rotate_token: bool = False,
) -> dict[str, Any]:
    """Operator accepts an external mailer source (--confirm)."""
    if not _ff():
        raise RuntimeError("not_configured")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")

    label = (source_label or "").strip() or "external-mailer"
    if len(label) > 128:
        raise ValueError("source_label too long")

    cfg = await _read_cfg()
    new_token = (token or "").strip() or None
    if rotate_token or (not cfg.get("token") and not new_token):
        new_token = secrets.token_urlsafe(24)
    elif not new_token:
        new_token = str(cfg.get("token") or "").strip() or secrets.token_urlsafe(24)

    now = datetime.now(timezone.utc).isoformat()
    payload = {
        "accepted": True,
        "source_label": label,
        "accepted_at": now,
        "accepted_by": (operator or "operator").strip() or "operator",
        "token": new_token,
    }
    await redis_call(database.redis_client.set, REDIS_CFG, json.dumps(payload))
    status = await status_payload()
    # Return token once so operator can wire the external mailer (not logged elsewhere).
    status["emitter_token"] = new_token
    status["ok"] = True
    return status


async def clear_source(*, operator: str) -> dict[str, Any]:
    """Revoke accepted source — back to not_configured."""
    if not _ff():
        raise RuntimeError("not_configured")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    _ = operator
    await redis_call(database.redis_client.delete, REDIS_CFG)
    return await status_payload()


def _host_from_link(link_url: str | None, host: str | None) -> str | None:
    if host and str(host).strip():
        return str(host).strip().lower().rstrip(".")
    if not link_url:
        return None
    try:
        parsed = urlparse(str(link_url))
        h = (parsed.hostname or "").strip().lower().rstrip(".")
        return h or None
    except Exception:
        return None


async def _already_seen(email_id: str) -> bool:
    if database.redis_client is None:
        return False
    # Per-id key so TTL works without Redis 6.2+ SET expiry helpers
    key = f"{REDIS_SEEN}:{email_id}"
    existing = await redis_call_or_none(database.redis_client.get, key)
    return bool(existing)


async def _mark_seen(email_id: str) -> None:
    if database.redis_client is None:
        return
    key = f"{REDIS_SEEN}:{email_id}"
    await redis_call(database.redis_client.set, key, "1", ex=_SEEN_TTL_SEC)


async def ingest_link(
    *,
    email_id: str,
    message_id: str | None = None,
    mail_from: str | None = None,
    subject: str | None = None,
    link_url: str | None = None,
    host: str | None = None,
    person: str | None = None,
    device_id: str | None = None,
    hostname: str | None = None,
    site: str | None = None,
    trace_id: str | None = None,
    summary: str | None = None,
    tenant_id: str = "global",
) -> dict[str, Any]:
    """Accept one email.link event from an external mailer. Idempotent on email_id."""
    status = await status_payload()
    if not status.get("configured"):
        raise RuntimeError("not_configured")

    eid = (email_id or "").strip()
    if not eid:
        raise ValueError("email_id required")
    if len(eid) > 256:
        raise ValueError("email_id too long")

    if await _already_seen(eid):
        raise LookupError("duplicate_email_id")

    host_n = _host_from_link(link_url, host)
    mid = (message_id or "").strip() or f"<{eid}@external.mailer>"
    person_n = corr_store.normalize_person(person) if person else None
    tid = (trace_id or "").strip() or corr_events.new_trace_id()
    tenant = (tenant_id or "global").strip() or "global"

    extra = {
        "email_id": eid,
        "message_id": mid,
        "mail_from": (mail_from or "").strip() or None,
        "subject": (subject or "").strip() or None,
        "link_url": (link_url or "").strip() or None,
        "source_type": "live",
    }

    # Stream + sync upsert (same pattern as cases/seed) so Admin sees email_refs immediately.
    emitted = await corr_events.emit_event(
        kind="email.link",
        tenant_id=tenant,
        trace_id=tid,
        person=person_n,
        device_id=device_id,
        host=host_n,
        hostname=hostname,
        site=site,
        qname=host_n,
        summary=summary or subject or f"email.link {eid}",
        source_type="live",
        extra=extra,
    )
    if not emitted:
        raise RuntimeError("emit_failed")

    evt: dict[str, Any] = {
        "kind": "email.link",
        "tenant_id": tenant,
        "trace_id": tid,
        "person": person_n,
        "device_id": device_id,
        "hostname": hostname,
        "site": site,
        "host": host_n,
        "qname": host_n,
        "summary": summary or subject or f"email.link {eid}",
        "source_type": "live",
        "ts": time.time(),
        "extra": extra,
        "message_id": mid,
        "mail_from": (mail_from or "").strip() or None,
        "subject": (subject or "").strip() or None,
        "link_url": (link_url or "").strip() or None,
        "email_id": eid,
    }
    await corr_store.upsert_from_event(evt)
    await _mark_seen(eid)

    now = datetime.now(timezone.utc).isoformat()
    correlated = False
    doc = await corr_store.get_by_trace(tenant, tid)
    case = corr_store.serialize_case(doc)
    refs = (case or {}).get("email_refs") or []
    correlated = any(
        str(r.get("email_id") or "") == eid or str(r.get("message_id") or "") == mid
        for r in refs
        if isinstance(r, dict)
    )
    if database.redis_client is not None:
        await redis_call(database.redis_client.set, REDIS_LAST, now)
        await redis_call(database.redis_client.set, REDIS_LAST_ID, eid)
        await redis_call(database.redis_client.incr, REDIS_COUNT)
        await redis_call(database.redis_client.incr, REDIS_COUNT_RECEIVED)
        if correlated:
            await redis_call(database.redis_client.incr, REDIS_COUNT_CORRELATED)

    return {
        "ok": True,
        "email_id": eid,
        "trace_id": tid,
        "case": case,
        "correlated": correlated,
        "honesty": HONESTY,
        "claims": _claims(),
    }


async def token_matches(presented: str | None) -> bool:
    """Constant-time compare against accepted emitter token."""
    if not presented:
        return False
    cfg = await _read_cfg()
    expected = str(cfg.get("token") or "").strip()
    if not expected:
        return False
    return secrets.compare_digest(presented.strip(), expected)


async def classify_url(
    *,
    url: str,
    mail_id: str | None = None,
    user_id: str | None = None,
    tenant_id: str = "global",
) -> dict[str, Any]:
    """R28-E: thin contract — external mailer POSTs URL → phish/miss verdict + trace_id.

    Reuses local intel / phish facade. No on-box mail. No Rspamd.
    """
    status = await status_payload()
    if not status.get("configured"):
        raise RuntimeError("not_configured")

    raw_url = (url or "").strip()
    if not raw_url:
        raise ValueError("url required")
    if len(raw_url) > 2048:
        raise ValueError("url too long")

    host = _host_from_link(raw_url, None)
    tid = corr_events.new_trace_id()
    verdict = "miss"
    reason = "no_match"
    try:
        from ..phish import service as phish_svc

        # rc18: this called phish_svc.evaluate_url / host_is_trap, which do not exist,
        # so every mail link came back "miss". check_url is the web warn path's own
        # check (local patterns, threat-intel domain and URL IOCs).
        ph = await phish_svc.check_url(raw_url, include_html=False, require_ff=False)
        if str(ph.get("verdict") or "").lower() == "warn":
            verdict = "warn"
            reason = ",".join(str(r) for r in (ph.get("reasons") or [])) or "phish_warn"
    except Exception as exc:
        logger.info("email classify phish path soft-fail: %s", exc)
        # Fall through to intel IOC domain check
        try:
            if host and database.redis_client is not None:
                hit = await redis_call_or_none(
                    database.redis_client.exists, f"ioc:domain:attacker:{host}"
                )
                if hit:
                    verdict = "warn"
                    reason = "attacker_ioc"
        except Exception:
            pass

    if database.redis_client is not None:
        await redis_call(database.redis_client.incr, REDIS_COUNT_CLASSIFY)
        if verdict == "warn":
            await redis_call(database.redis_client.incr, REDIS_COUNT_CLASSIFY_WARN)

    return {
        "ok": True,
        "url": raw_url,
        "host": host,
        "mail_id": (mail_id or "").strip() or None,
        "user_id": (user_id or "").strip() or None,
        "tenant_id": (tenant_id or "global").strip() or "global",
        "verdict": verdict,
        "reason": reason,
        "trace_id": tid,
        "honesty": CLASSIFY_HONESTY,
        "claims": {
            **_claims(),
            "mail_gateway": False,
            "on_box_mail_server": False,
            "rspamd_default": False,
        },
    }
