"""ME-5: read-only Microsoft 365 mailbox sync (Microsoft Graph, app-only).

For each configured mailbox: delta query on the Inbox → new messages fetched as MIME (.eml) → written
into the inbound watch folder, so the ME-4 pipeline checks every link (and keeps a quarantine copy).
The mailbox itself is never changed. First sync takes only the last MAIL_SYNC_BACKFILL_HOURS.

Needs an Entra ID app registration with the *application* permission Mail.Read (admin consent);
best practice: restrict it to the listed mailboxes with an Exchange application access policy.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from . import settings as mail_settings

logger = logging.getLogger(__name__)

_DOC_ID = "graph_sync"
GRAPH = "https://graph.microsoft.com/v1.0"
LOGIN = "https://login.microsoftonline.com"
MAX_MAILBOXES = 50
MAX_MESSAGES_PER_RUN = 200
_GUID = re.compile(r"^[0-9a-fA-F-]{36}$")
_status: dict[str, Any] = {"last_run": None, "mailboxes": {}, "error": ""}


def status() -> dict[str, Any]:
    return json.loads(json.dumps(_status, default=str))


def _coll():
    return mail_settings._coll()


def validate(body: dict[str, Any]) -> dict[str, Any]:
    tenant = str(body.get("tenant_id") or "").strip()
    client = str(body.get("client_id") or "").strip()
    if tenant and not _GUID.match(tenant):
        raise ValueError("tenant_id must be the directory (tenant) ID, a GUID")
    if client and not _GUID.match(client):
        raise ValueError("client_id must be the application (client) ID, a GUID")
    boxes = []
    for b in body.get("mailboxes") or []:
        b = str(b or "").strip().lower()
        if not b:
            continue
        if "@" not in b or len(b) > 254 or any(c in b for c in " \r\n,;<>/"):
            raise ValueError(f"not a mailbox address: {b[:60]}")
        boxes.append(b)
    if len(boxes) > MAX_MAILBOXES:
        raise ValueError(f"at most {MAX_MAILBOXES} mailboxes")
    return {"tenant_id": tenant, "client_id": client, "mailboxes": sorted(set(boxes)),
            "enabled": bool(body.get("enabled")) and bool(tenant and client and boxes)}


async def load() -> dict[str, Any]:
    coll = _coll()
    doc = (await coll.find_one({"_id": _DOC_ID}) if coll is not None else None) or {}
    return {"tenant_id": doc.get("tenant_id", ""), "client_id": doc.get("client_id", ""),
            "mailboxes": list(doc.get("mailboxes") or []), "enabled": bool(doc.get("enabled")),
            "secret": mail_settings.decrypt(doc.get("secret_enc", "")), "delta": dict(doc.get("delta") or {})}


def public(s: dict[str, Any]) -> dict[str, Any]:
    return {"tenant_id": s["tenant_id"], "client_id": s["client_id"], "mailboxes": s["mailboxes"],
            "enabled": s["enabled"], "secret_set": bool(s.get("secret")), "status": status()}


async def save(body: dict[str, Any], *, actor: str) -> dict[str, Any]:
    clean = validate(body)
    coll = _coll()
    if coll is None:
        raise RuntimeError("Mongo unavailable: sync settings not saved")
    upd: dict[str, Any] = {**clean, "updated_at": datetime.now(UTC), "updated_by": actor}
    if body.get("client_secret") is not None:  # write-only
        upd["secret_enc"] = mail_settings.encrypt(str(body["client_secret"]))
    await coll.update_one({"_id": _DOC_ID}, {"$set": upd}, upsert=True)
    return public(await load())


async def _token(client: httpx.AsyncClient, s: dict[str, Any]) -> str:
    r = await client.post(
        f"{LOGIN}/{s['tenant_id']}/oauth2/v2.0/token",
        data={"client_id": s["client_id"], "client_secret": s["secret"], "grant_type": "client_credentials",
              "scope": "https://graph.microsoft.com/.default"},
    )
    if r.status_code != 200:
        err = (r.json().get("error_description") if r.headers.get("content-type", "").startswith("application/json") else r.text) or ""
        raise PermissionError(f"sign-in to Microsoft refused ({r.status_code}): {str(err)[:160]}")
    return r.json()["access_token"]


def _watch_dir() -> Path:
    return Path(os.getenv("EMAIL_EML_WATCH_DIR", "/data/eml-inbox"))


async def _write_eml(raw: bytes, box: str) -> None:
    d = _watch_dir()
    d.mkdir(parents=True, exist_ok=True)
    name = f"graph-{re.sub(r'[^a-z0-9]+', '_', box)[:40]}-{uuid.uuid4().hex}"
    tmp = d / f".{name}.part"
    await asyncio.to_thread(tmp.write_bytes, raw)
    await asyncio.to_thread(os.replace, tmp, d / f"{name}.eml")  # watcher only sees complete *.eml


async def sync_mailbox(client: httpx.AsyncClient, token: str, box: str, delta_link: str | None,
                       *, now: datetime | None = None) -> tuple[int, str | None]:
    """Fetch new Inbox messages since delta_link. Returns (messages written, new delta link)."""
    now = now or datetime.now(UTC)
    h = {"Authorization": f"Bearer {token}", "Prefer": "odata.maxpagesize=50"}
    if delta_link:
        url, first = delta_link, False
    else:
        since = (now - timedelta(hours=int(os.getenv("MAIL_SYNC_BACKFILL_HOURS", "24")))).strftime("%Y-%m-%dT%H:%M:%SZ")
        url = (f"{GRAPH}/users/{quote(box)}/mailFolders/inbox/messages/delta"
               f"?$select=id,receivedDateTime&$filter=receivedDateTime+ge+{since}")
        first = True
    written, new_delta = 0, None
    while url and written < MAX_MESSAGES_PER_RUN:
        r = await client.get(url, headers=h)
        if r.status_code == 410 or (r.status_code == 400 and not first):
            return written, None  # delta link expired: next run starts a fresh (backfill-bounded) sync
        r.raise_for_status()
        body = r.json()
        for m in body.get("value", []):
            if "@removed" in m or not m.get("id"):
                continue
            mime = await client.get(f"{GRAPH}/users/{quote(box)}/messages/{quote(m['id'])}/$value", headers={"Authorization": h["Authorization"]})
            if mime.status_code == 404:
                continue
            mime.raise_for_status()
            await _write_eml(mime.content, box)
            written += 1
            if written >= MAX_MESSAGES_PER_RUN:
                break
        url = body.get("@odata.nextLink")
        new_delta = body.get("@odata.deltaLink") or new_delta
    return written, new_delta or delta_link


async def run_once() -> dict[str, Any]:
    s = await load()
    if not s["enabled"] or not s["secret"]:
        return {"ran": False, "reason": "not_configured"}
    out: dict[str, Any] = {"ran": True, "messages": 0, "errors": {}}
    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            token = await _token(client, s)
        except Exception as exc:  # noqa: BLE001
            _status.update(last_run=datetime.now(UTC).isoformat(), error=str(exc)[:200])
            await _raise_or_clear({"sign-in": str(exc)[:200]})
            return {"ran": True, "messages": 0, "errors": {"*": str(exc)[:200]}}
        deltas = dict(s["delta"])
        for box in s["mailboxes"]:
            try:
                n, link = await sync_mailbox(client, token, box, deltas.get(box))
                deltas[box] = link
                out["messages"] += n
                _status["mailboxes"][box] = {"ok": True, "last": datetime.now(UTC).isoformat(), "new": n}
            except Exception as exc:  # noqa: BLE001 — one bad mailbox must not stop the others
                out["errors"][box] = f"{type(exc).__name__}: {str(exc)[:160]}"
                _status["mailboxes"][box] = {"ok": False, "last": datetime.now(UTC).isoformat(), "error": out["errors"][box]}
    coll = _coll()
    if coll is not None:
        await coll.update_one({"_id": _DOC_ID}, {"$set": {"delta": deltas, "last_run": datetime.now(UTC)}})
    _status.update(last_run=datetime.now(UTC).isoformat(), error="; ".join(f"{k}: {v}" for k, v in out["errors"].items())[:300])
    await _raise_or_clear(out["errors"])
    return out


_STATUS_COLLECTION = "mail_engine_status"
_STATUS_DOC_ID = "mail.sync_failed"


def _status_coll():
    """Dedicated status collection (F-340): never notifications_inbox."""
    from .. import database

    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database[_STATUS_COLLECTION]


async def _raise_or_clear(errors: dict[str, str]) -> None:
    """Record sync failures on mail_engine_status (F-340: no notifications_inbox writes)."""
    try:
        coll = _status_coll()
        if coll is None:
            return
        now = datetime.now(UTC).isoformat()
        if errors:
            await coll.update_one(
                {"_id": _STATUS_DOC_ID},
                {
                    "$set": {
                        "state": "firing",
                        "source": "mail-engine",
                        "name": "mail.sync_failed",
                        "severity": "warning",
                        "summary": (
                            f"Microsoft 365 sync failed for {len(errors)} mailbox(es): "
                            f"{', '.join(sorted(errors))[:200]}"
                        ),
                        "updated_at": now,
                        "errors": dict(errors),
                    }
                },
                upsert=True,
            )
        else:
            await coll.update_one(
                {"_id": _STATUS_DOC_ID},
                {"$set": {"state": "resolved", "updated_at": now, "errors": {}}, "$unset": {"summary": ""}},
                upsert=True,
            )
    except Exception:
        logger.warning("could not record sync status in mail_engine_status", exc_info=True)


async def test_connection() -> dict[str, Any]:
    """Sign in and read one message header from the first mailbox (nothing is stored)."""
    s = await load()
    if not (s["tenant_id"] and s["client_id"] and s["secret"] and s["mailboxes"]):
        return {"ok": False, "reason": "not_configured"}
    async with httpx.AsyncClient(timeout=20.0) as client:
        try:
            token = await _token(client, s)
        except PermissionError as exc:
            return {"ok": False, "reason": "auth_failed", "detail": str(exc)}
        except httpx.HTTPError as exc:
            return {"ok": False, "reason": "unreachable", "detail": type(exc).__name__}
        box = s["mailboxes"][0]
        r = await client.get(f"{GRAPH}/users/{quote(box)}/mailFolders/inbox/messages?$top=1&$select=id",
                             headers={"Authorization": f"Bearer {token}"})
        if r.status_code == 200:
            return {"ok": True, "mailbox": box}
        return {"ok": False, "reason": "mailbox_denied" if r.status_code in (401, 403) else f"graph_{r.status_code}", "mailbox": box}


async def loop() -> None:
    interval = max(60, int(os.getenv("MAIL_SYNC_INTERVAL_SECONDS", "120")))
    while True:
        await asyncio.sleep(interval)
        try:
            await run_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("graph mailbox sync failed", exc_info=True)
