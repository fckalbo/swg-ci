"""ME-6: SNMP v2c traps for System / Security problems, to the customer's NMS (PRTG, Zabbix, Nagios).

Destination + community stored with the engine key (community is a shared secret). Trap OID is
configurable: Amastan has no IANA enterprise number yet, so the default is Net-SNMP's
placeholder arc (netSnmpPlaceholder, 1.3.6.1.4.1.8072.9999.9999) — set SNMP_TRAP_OID once one exists.
Varbinds under the trap OID: .1 title, .2 severity, .3 category, .4 problem key, .5 state.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import uuid
from datetime import UTC, datetime
from typing import Any

from pymongo.errors import DuplicateKeyError

from . import outbound
from . import settings as mail_settings

_DOC_ID = "snmp_traps"
DEFAULT_OID = "1.3.6.1.4.1.8072.9999.9999"


def trap_oid() -> str:
    return (os.getenv("SNMP_TRAP_OID") or DEFAULT_OID).strip()


def _coll():
    return mail_settings._coll()


def validate(body: dict[str, Any]) -> dict[str, Any]:
    host = str(body.get("host") or "").strip()
    if host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or any(c in host for c in " /\\@:"):
                raise ValueError("host must be an IP address or hostname") from None
    port = int(body.get("port") or 162)
    if not 1 <= port <= 65535:
        raise ValueError("port must be 1-65535")
    return {"host": host, "port": port, "enabled": bool(body.get("enabled")) and bool(host)}


async def load() -> dict[str, Any]:
    coll = _coll()
    doc = await coll.find_one({"_id": _DOC_ID}) if coll is not None else None
    doc = doc or {}
    return {"host": doc.get("host", ""), "port": int(doc.get("port") or 162), "enabled": bool(doc.get("enabled")),
            "community": mail_settings.decrypt(doc.get("community_enc", ""))}


def public(s: dict[str, Any]) -> dict[str, Any]:
    return {"host": s["host"], "port": s["port"], "enabled": s["enabled"], "community_set": bool(s.get("community")),
            "trap_oid": trap_oid()}


async def save(body: dict[str, Any], *, actor: str) -> dict[str, Any]:
    clean = validate(body)
    coll = _coll()
    if coll is None:
        raise RuntimeError("Mongo unavailable: SNMP settings not saved")
    upd: dict[str, Any] = {**clean, "updated_at": datetime.now(UTC), "updated_by": actor}
    if body.get("community") is not None:  # write-only, like the SMTP password
        upd["community_enc"] = mail_settings.encrypt(str(body["community"]))
    await coll.update_one({"_id": _DOC_ID}, {"$set": upd}, upsert=True)
    return public(await load())


async def _send(s: dict[str, Any], *, title: str, severity: str, category: str, key: str, state: str) -> None:
    from pysnmp.hlapi.v3arch.asyncio import (
        CommunityData, ContextData, NotificationType, ObjectIdentity, ObjectType, OctetString, SnmpEngine,
        UdpTransportTarget, send_notification,
    )

    base = trap_oid()
    engine = SnmpEngine()
    try:
        target = await UdpTransportTarget.create((s["host"], s["port"]), timeout=5, retries=1)
        err, _status, _idx, _vb = await send_notification(
            engine,
            CommunityData(s.get("community") or "public", mpModel=1),
            target,
            ContextData(),
            "trap",
            NotificationType(ObjectIdentity(base)).add_varbinds(
                ObjectType(ObjectIdentity(f"{base}.1"), OctetString(title[:250])),
                ObjectType(ObjectIdentity(f"{base}.2"), OctetString(severity[:32])),
                ObjectType(ObjectIdentity(f"{base}.3"), OctetString(category[:32])),
                ObjectType(ObjectIdentity(f"{base}.4"), OctetString(key[:200])),
                ObjectType(ObjectIdentity(f"{base}.5"), OctetString(state[:32])),
            ),
        )
        if err:
            raise RuntimeError(str(err))
    finally:
        engine.close_dispatcher()


async def trap(*, title: str, severity: str = "critical", category: str = "system", key: str = "",
               state: str = "open", idempotency_key: str | None = None, force: bool = False) -> dict[str, Any]:
    s = await load()
    coll = outbound._coll()
    row: dict[str, Any] = {"_id": uuid.uuid4().hex, "kind": "snmp", "to": [f"{s['host']}:{s['port']}"],
                           "subject": title[:250], "status": "queued", "attempts": 1, "created_at": datetime.now(UTC)}
    if idempotency_key:
        row["idempotency_key"] = idempotency_key[:200]
    if coll is not None:
        try:
            await coll.insert_one(row)
        except DuplicateKeyError:
            prev = await coll.find_one({"idempotency_key": row["idempotency_key"]})
            if prev and prev.get("status") == "sent":
                return {"status": "sent", "duplicate": True}
            row["_id"] = prev["_id"] if prev else row["_id"]

    async def finish(status: str, **extra: Any) -> dict[str, Any]:
        row.update(status=status, **extra)
        if coll is not None:
            await coll.update_one({"_id": row["_id"]}, {"$set": {k: v for k, v in row.items() if k != "_id"}})
        return {"status": status, **extra}

    if not s["host"] or not (s["enabled"] or force):
        return await finish("failed", reason="not_configured")
    try:
        await _send(s, title=title, severity=severity, category=category, key=key, state=state)
    except (OSError, socket.gaierror, RuntimeError, TimeoutError) as exc:
        return await finish("failed", reason="unreachable", detail=str(exc)[:200])
    # UDP traps are fire-and-forget: "sent" = handed to the network, the NMS confirms receipt.
    return await finish("sent", sent_at=datetime.now(UTC))
