"""Mongo ``investigation_cases`` — correlator-only upserts (One story / PR11)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId

from .. import database

CASE_STATUSES = frozenset({"open", "investigating", "resolved", "false_positive"})

# Timeline tab buckets for Admin Case Assembly v1 (+ PR21 email)
SOURCE_TABS = ("proxy", "dns", "av", "dlp", "email", "pilot", "other")

# 107 #5: kinds that auto-open an investigation case when a principal is known.
AUTO_OPEN_KIND_PREFIXES = (
    "dlp.",
    "proxy.block",
    "proxy.rbi",
    "email.",
    "scan.malware",
    "av.",
)
AUTO_OPEN_WINDOW_HOURS = 24

EMAIL_HONESTY = (
    "Email link refs join this One Story case when an email.link / lab.email_link "
    "event is correlated — help with email links, not a mail gateway. "
    "External mailer integration may POST /api/v1/integrations/email/link. "
    "Does not replace a mail gateway. Not CRM. Not laptop EDR. No on-box mail server."
)


def normalize_person(person: str | None) -> str | None:
    """Preserve DOMAIN\\user. SSH ForceCommand often eats ``\\`` — prefer DOMAIN/user."""
    if person is None:
        return None
    p = str(person).strip()
    if not p:
        return None
    if "\\" not in p and "/" in p:
        left, _, right = p.partition("/")
        if left and right and "/" not in right:
            return f"{left}\\{right}"
    return p


def person_principal(person: str | None) -> str | None:
    """Canonical lower-cased principal for auto-open / attribution (107)."""
    raw = normalize_person(person)
    if not raw:
        return None
    try:
        from ..access.principal import normalize_principal

        key = normalize_principal(raw)
        return key or raw.casefold()
    except Exception:
        return raw.casefold()


def should_auto_open(kind: str, person: str | None) -> bool:
    if not person_principal(person):
        return False
    k = (kind or "").strip().lower()
    return any(k.startswith(p) or k == p.rstrip(".") for p in AUTO_OPEN_KIND_PREFIXES)


def source_tab_for_kind(kind: str) -> str:
    k = (kind or "").strip().lower()
    if k.startswith("scan.") or k.startswith("av."):
        return "av"
    if k.startswith("dns."):
        return "dns"
    if k.startswith("dlp."):
        return "dlp"
    if k.startswith("email.") or k in ("lab.email_link", "lab.email"):
        return "email"
    if k.startswith("pilot."):
        return "pilot"
    if k.startswith("proxy.") or k.startswith("classify.") or k.startswith("wasm."):
        return "proxy"
    return "other"


def is_email_event_kind(kind: str) -> bool:
    k = (kind or "").strip().lower()
    return k.startswith("email.") or k in ("lab.email_link", "lab.email")


def _dedupe_email_refs(refs: list[Any]) -> list[dict[str, Any]]:
    """Collapse stream+sync double upserts that differ only by ts float noise."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in refs:
        if not isinstance(raw, dict):
            continue
        key = (
            str(raw.get("email_id") or "").strip()
            or str(raw.get("message_id") or "").strip()
            or str(raw.get("link_url") or "").strip()
        )
        if not key:
            key = "|".join(str(raw.get(k) or "") for k in ("kind", "mail_from", "subject", "host"))
        if key in seen:
            continue
        seen.add(key)
        out.append(raw)
    return out


def _now() -> datetime:
    return datetime.now(UTC)


def serialize_case(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    if not doc:
        return None

    def _iso(v: Any) -> Any:
        return v.isoformat() if hasattr(v, "isoformat") else v

    timeline = list(doc.get("timeline") or [])[-100:]
    by_source: dict[str, list[dict[str, Any]]] = {t: [] for t in SOURCE_TABS}
    for e in timeline:
        tab = str(e.get("source") or source_tab_for_kind(str(e.get("kind") or "")))
        if tab not in by_source:
            tab = "other"
        by_source[tab].append(e)

    return {
        "case_id": str(doc.get("_id", "")),
        "tenant_id": doc.get("tenant_id"),
        "trace_id": doc.get("trace_id"),
        "status": doc.get("status") or "open",
        "person": doc.get("person"),
        "person_principal": doc.get("person_principal") or person_principal(doc.get("person")),
        "user_source": doc.get("user_source"),
        "auto_opened": bool(doc.get("auto_opened")),
        "auto_open_reason": doc.get("auto_open_reason"),
        "related_case_ids": list(doc.get("related_case_ids") or []),
        "device_id": doc.get("device_id"),
        "hostname": doc.get("hostname"),
        "site": doc.get("site"),
        "hosts": list(doc.get("hosts") or []),
        "qnames": list(doc.get("qnames") or []),
        "files": list(doc.get("files") or []),
        "dlp_event_ids": list(doc.get("dlp_event_ids") or []),
        "email_refs": _dedupe_email_refs(doc.get("email_refs") or []),
        "timeline": timeline,
        "timeline_by_source": by_source,
        "evidence_uris": list(doc.get("evidence_uris") or []),
        "sources": list(doc.get("sources") or []),
        "assembly": doc.get("assembly") or "v1",
        "honesty": (
            "One-story investigation case — correlator projection only; "
            "not a laptop antivirus substitute and not a CRM."
        ),
        "claims": {
            "crm": False,
            "edr": False,
            "mail_gateway": False,
        },
        "created_at": _iso(doc.get("created_at")),
        "updated_at": _iso(doc.get("updated_at")),
    }


async def get_case(case_id: str, *, tenant_id: str | None = None) -> dict[str, Any] | None:
    coll = database.investigation_cases_collection
    if coll is None:
        return None
    try:
        oid = ObjectId(case_id.strip())
    except (InvalidId, AttributeError):
        return None
    q: dict[str, Any] = {"_id": oid}
    if tenant_id:
        q["tenant_id"] = tenant_id
    return await coll.find_one(q)


async def get_by_trace(tenant_id: str, trace_id: str) -> dict[str, Any] | None:
    coll = database.investigation_cases_collection
    if coll is None or not trace_id:
        return None
    return await coll.find_one({"tenant_id": tenant_id, "trace_id": trace_id})


async def list_cases(
    *,
    tenant_id: str,
    limit: int = 50,
    status: str | None = None,
    person: str | None = None,
) -> list[dict[str, Any]]:
    coll = database.investigation_cases_collection
    if coll is None:
        return []
    q: dict[str, Any] = {"tenant_id": tenant_id}
    if status:
        q["status"] = status
    prin = person_principal(person)
    if prin:
        q["$or"] = [
            {"person_principal": prin},
            {"person": {"$regex": f"^{prin}$", "$options": "i"}},
        ]
    cursor = coll.find(q).sort("updated_at", -1).limit(max(1, min(limit, 200)))
    return [doc async for doc in cursor]


async def find_open_for_principal(
    tenant_id: str,
    principal: str,
    *,
    within_hours: int = AUTO_OPEN_WINDOW_HOURS,
    exclude_trace_id: str | None = None,
) -> dict[str, Any] | None:
    """Most recent open/investigating case for this principal in the auto-open window."""
    coll = database.investigation_cases_collection
    if coll is None or not principal:
        return None
    since = datetime.now(UTC) - timedelta(hours=max(1, int(within_hours)))
    q: dict[str, Any] = {
        "tenant_id": tenant_id,
        "person_principal": principal,
        "status": {"$in": ["open", "investigating"]},
        "updated_at": {"$gte": since},
    }
    if exclude_trace_id:
        q["trace_id"] = {"$ne": exclude_trace_id}
    return await coll.find_one(q, sort=[("updated_at", -1)])


async def upsert_from_event(event: dict[str, Any]) -> dict[str, Any] | None:
    """Correlator-only path: merge one stream event into investigation_cases."""
    coll = database.investigation_cases_collection
    if coll is None:
        return None
    trace_id = str(event.get("trace_id") or "").strip()
    if not trace_id:
        return None
    tenant_id = str(event.get("tenant_id") or "global").strip() or "global"
    kind = str(event.get("kind") or "event").strip() or "event"
    src_tab = source_tab_for_kind(kind)
    now = _now()
    ts = event.get("ts")
    try:
        ts_f = float(ts) if ts is not None else now.timestamp()
    except (TypeError, ValueError):
        ts_f = now.timestamp()

    host = (event.get("host") or "").strip().lower().rstrip(".") or None
    qname = (event.get("qname") or host or "").strip().lower().rstrip(".") or None
    person = normalize_person((event.get("person") or "").strip() or None)
    prin = person_principal(person)
    device_id = (event.get("device_id") or "").strip() or None
    hostname = (event.get("hostname") or "").strip() or None
    site = (event.get("site") or "").strip() or None
    sha256 = (event.get("sha256") or "").strip().lower() or None
    signature = (event.get("signature") or "").strip() or None
    verdict = (event.get("verdict") or "").strip().lower() or None
    dlp_event_id = (event.get("dlp_event_id") or "").strip() or None
    extra = event.get("extra") if isinstance(event.get("extra"), dict) else {}
    if not dlp_event_id and extra.get("event_id"):
        dlp_event_id = str(extra.get("event_id")).strip() or None
    if not site and extra.get("site"):
        site = str(extra.get("site")).strip() or None
    if not hostname and extra.get("hostname"):
        hostname = str(extra.get("hostname")).strip() or None

    source_type = (event.get("source_type") or extra.get("source_type") or "").strip().lower()
    if source_type not in ("live", "seed"):
        # Operator /cases/seed and lab.* kinds are seeds; sensor emits pass live explicitly.
        if kind.startswith("lab.") or "seed" in str(event.get("summary") or "").lower():
            source_type = "seed"
        else:
            source_type = "live"

    user_source = None
    if prin:
        try:
            from ..access.principal import classify_user_source

            user_source = classify_user_source(person)
        except Exception:
            user_source = "unknown"

    kasm_id = (extra.get("kasm_id") or event.get("kasm_id") or "").strip() or None
    connect_url = (extra.get("connect_url") or event.get("connect_url") or "").strip() or None

    message_id = (
        (extra.get("message_id") or event.get("message_id") or "").strip() or None
    )
    email_id = (extra.get("email_id") or event.get("email_id") or "").strip() or None
    mail_from = (extra.get("mail_from") or event.get("mail_from") or "").strip() or None
    subject = (extra.get("subject") or event.get("subject") or "").strip() or None
    link_url = (extra.get("link_url") or event.get("link_url") or "").strip() or None
    if not link_url and host and is_email_event_kind(kind):
        link_url = f"https://{host}/"

    email_ref = None
    if is_email_event_kind(kind):
        email_ref = {
            "email_id": email_id,
            "message_id": message_id or email_id or f"seed-{trace_id[:12]}",
            "mail_from": mail_from,
            "subject": subject or (event.get("summary") or kind),
            "link_url": link_url,
            "host": host,
            "kind": kind,
            "source_type": source_type,
            "ts": datetime.fromtimestamp(ts_f, tz=UTC).isoformat(),
        }

    entry = {
        "ts": datetime.fromtimestamp(ts_f, tz=UTC).isoformat(),
        "kind": kind,
        "source": src_tab,
        "source_type": source_type,
        "summary": event.get("summary") or kind,
        "host": host,
        "qname": qname,
        "sha256": sha256,
        "signature": signature,
        "verdict": verdict,
        "dlp_event_id": dlp_event_id,
        "kasm_id": kasm_id,
        "connect_url": connect_url,
        "message_id": message_id,
        "mail_from": mail_from,
        "subject": subject,
        "link_url": link_url,
    }

    file_row = None
    if sha256:
        file_row = {
            "sha256": sha256,
            "signature": signature,
            "verdict": verdict,
            "kind": kind,
        }

    existing = await coll.find_one({"tenant_id": tenant_id, "trace_id": trace_id})

    if existing is None:
        auto = should_auto_open(kind, person)
        related: list[str] = []
        if auto and prin:
            peer = await find_open_for_principal(
                tenant_id, prin, exclude_trace_id=trace_id
            )
            if peer and peer.get("_id"):
                related.append(str(peer["_id"]))
        doc: dict[str, Any] = {
            "tenant_id": tenant_id,
            "trace_id": trace_id,
            "status": "open",
            "person": person,
            "person_principal": prin,
            "user_source": user_source,
            "auto_opened": auto,
            "auto_open_reason": kind if auto else None,
            "related_case_ids": related,
            "device_id": device_id,
            "hostname": hostname,
            "site": site,
            "hosts": [host] if host else [],
            "qnames": [qname] if qname else [],
            "files": [file_row] if file_row else [],
            "dlp_event_ids": [dlp_event_id] if dlp_event_id else [],
            "email_refs": [email_ref] if email_ref else [],
            "timeline": [entry],
            "evidence_uris": [],
            "sources": [src_tab],
            "assembly": "v1-lc-b",
            "created_at": now,
            "updated_at": now,
        }
        try:
            await coll.insert_one(doc)
            # Cross-link peer case (no timeline merge — honesty: separate traces)
            if related:
                try:
                    await coll.update_one(
                        {"_id": ObjectId(related[0])},
                        {"$addToSet": {"related_case_ids": str(doc["_id"])}},
                    )
                except Exception:
                    pass
            # PR26: best-effort outbound notify on new case (never blocks correlator)
            try:
                from ..webhooks import notify as webhook_notify

                await webhook_notify.dispatch_safe("case.created", serialize_case(doc))
            except Exception:
                pass
            return doc
        except Exception as exc:
            # Race with correlator consumer on same trace_id — fall through to update.
            if "DuplicateKey" not in type(exc).__name__ and "E11000" not in str(exc):
                raise
            existing = await coll.find_one({"tenant_id": tenant_id, "trace_id": trace_id})
            if existing is None:
                raise

    updates: dict[str, Any] = {"updated_at": now}
    add_to_set: dict[str, Any] = {}
    if person and not existing.get("person"):
        updates["person"] = person
    if prin and not existing.get("person_principal"):
        updates["person_principal"] = prin
    if user_source and not existing.get("user_source"):
        updates["user_source"] = user_source
    # Significant event on an existing open case → stamp auto_opened if principal known
    if should_auto_open(kind, person or existing.get("person")) and not existing.get("auto_opened"):
        updates["auto_opened"] = True
        updates["auto_open_reason"] = kind
    if device_id and not existing.get("device_id"):
        updates["device_id"] = device_id
    if hostname and not existing.get("hostname"):
        updates["hostname"] = hostname
    if site and not existing.get("site"):
        updates["site"] = site
    if host:
        add_to_set["hosts"] = host
    if qname:
        add_to_set["qnames"] = qname
    if file_row:
        add_to_set["files"] = file_row
    if dlp_event_id:
        add_to_set["dlp_event_ids"] = dlp_event_id
    if email_ref:
        add_to_set["email_refs"] = email_ref
    add_to_set["sources"] = src_tab

    ops: dict[str, Any] = {
        "$set": updates,
        "$push": {"timeline": {"$each": [entry], "$slice": -100}},
    }
    if add_to_set:
        ops["$addToSet"] = add_to_set
    await coll.update_one({"_id": existing["_id"]}, ops)
    return await coll.find_one({"_id": existing["_id"]})
