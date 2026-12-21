"""ME-6: chat channels (Teams / Slack / generic webhook) through Apprise, owned by the mail engine.

Channel URLs carry secrets (webhook tokens): stored encrypted with the engine key, shown masked,
write-only like the SMTP password. One Apprise call per message; each send lands in the same
delivery log as mail (kind "chat") with an idempotency key so a restart never double-posts.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from pymongo.errors import DuplicateKeyError

from .. import database
from . import direct_alerts, outbound
from . import settings as mail_settings

logger = logging.getLogger(__name__)

_DOC_ID = "chat_channels"
MAX_CHANNELS = 10


def _coll():
    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database[mail_settings._COLLECTION]


def mask(url: str) -> str:
    """scheme://host…/••••  — enough to recognise a channel, never the token."""
    m = re.match(r"^([a-z0-9+]+)://([^/]*)", url or "", re.I)
    if not m:
        return "••••"
    host = m.group(2)
    return f"{m.group(1)}://{host[:12]}{'…' if len(host) > 12 else ''}/••••"


def validate(urls: list[str]) -> list[str]:
    import apprise

    clean: list[str] = []
    for u in urls or []:
        u = str(u or "").strip()
        if not u:
            continue
        if len(clean) >= MAX_CHANNELS:
            raise ValueError(f"at most {MAX_CHANNELS} channels")
        if not apprise.Apprise().add(u):
            raise ValueError(f"not a supported channel URL: {mask(u)}")
        clean.append(u)
    return clean


async def load() -> list[str]:
    coll = _coll()
    doc = await coll.find_one({"_id": _DOC_ID}) if coll is not None else None
    raw = mail_settings.decrypt((doc or {}).get("urls_enc", ""))
    try:
        urls = list(json.loads(raw)) if raw else []
    except ValueError:
        return []
    if coll is not None:
        # W6F-LABA-ALERTS (LABA-02): the copy MongoDBDown is posted from while the database is down.
        direct_alerts.remember_channels(urls)
    return urls


async def public() -> dict[str, Any]:
    urls = await load()
    return {"channels": [{"index": i, "label": mask(u)} for i, u in enumerate(urls)]}


async def save(urls: list[str], *, actor: str) -> dict[str, Any]:
    clean = validate(urls)
    coll = _coll()
    if coll is None:
        raise RuntimeError("Mongo unavailable: channels not saved")
    await coll.update_one(
        {"_id": _DOC_ID},
        {"$set": {"urls_enc": mail_settings.encrypt(json.dumps(clean)), "updated_at": datetime.now(UTC), "updated_by": actor}},
        upsert=True,
    )
    return await public()


async def add(url: str, *, actor: str) -> dict[str, Any]:
    return await save([*await load(), url], actor=actor)


async def remove(index: int, *, actor: str) -> dict[str, Any]:
    urls = await load()
    if not 0 <= index < len(urls):
        raise ValueError("no such channel")
    del urls[index]
    return await save(urls, actor=actor)


# W6F LABA-17: the alert's severity reaches the channel (Apprise colour / icon), not always "info".
_NOTIFY_TYPE_BY_SEVERITY = {"critical": "failure", "warning": "warning", "info": "info"}


def notify_type_for(severity: str | None, state: str | None = None) -> str:
    """Apprise notify type: critical → failure, warning → warning, cleared → success, else info."""
    if str(state or "").lower() == "cleared":
        return "success"
    return _NOTIFY_TYPE_BY_SEVERITY.get(str(severity or "").lower(), "info")


def _notify_sync(urls: list[str], title: str, body: str, notify_type: str = "info") -> bool:
    import apprise

    a = apprise.Apprise()
    for u in urls:
        a.add(u)
    return bool(a.notify(title=title[:250], body=body[:4000], notify_type=notify_type))


async def notify(
    *,
    title: str,
    body: str,
    idempotency_key: str | None = None,
    severity: str | None = None,
    state: str | None = None,
) -> dict[str, Any]:
    notify_type = notify_type_for(severity, state)
    urls = await load()
    coll = outbound._coll()
    row: dict[str, Any] = {"_id": uuid.uuid4().hex, "kind": "chat", "to": [mask(u) for u in urls],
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

    if not urls:
        return await finish("failed", reason="no_channels")
    try:
        ok = await asyncio.wait_for(asyncio.to_thread(_notify_sync, urls, title, body, notify_type), timeout=30)
    except Exception as exc:  # noqa: BLE001
        logger.warning("chat notify failed: %s", type(exc).__name__)
        return await finish("failed", reason="unreachable")
    return await finish("sent", sent_at=datetime.now(UTC)) if ok else await finish("failed", reason="channel_refused")
