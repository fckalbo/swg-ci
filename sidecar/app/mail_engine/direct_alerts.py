"""W6F-LABA-ALERTS (LABA-02): alerts that reach the chat channels while MongoDB is down.

The bell (notifications_inbox), the chat/email dispatch and the chat channel list all live in
MongoDB, so a MongoDB outage (Lab A S42, 4 minutes) could not be announced at all. Alertmanager
sends alerts labelled ``delivery="direct"`` (MongoDBDown) to ``POST /v1/alertmanager`` here; this
module posts them to the chat channels without touching the database:

- the channel list comes from an encrypted copy next to the engine key (same key as the SMTP
  password), refreshed every time the list is read from or saved to MongoDB and when the engine
  starts;
- no copy (never read since this change, or unreadable) is a failure (503: Alertmanager retries and
  counts it), never a silent success; an empty list is "no channels" (nothing to post).

Everything else keeps going through the bell and dispatch (it would otherwise post twice).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Any

from . import settings as mail_settings

logger = logging.getLogger(__name__)

CACHE_NAME = "chat-channels.enc"
MAX_ALERTS = 10


def _cache_path() -> Path:
    return mail_settings._key_path().parent / CACHE_NAME


def cached_channels() -> list[str] | None:
    """The last channel list read from MongoDB; None when there is no readable copy."""
    path = _cache_path()
    try:
        raw = mail_settings.decrypt(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None
    if not raw:
        return None
    try:
        urls = json.loads(raw)
    except ValueError:
        return None
    return [str(u) for u in urls] if isinstance(urls, list) else None


def remember_channels(urls: list[str]) -> None:
    """Keep the copy in step with MongoDB (0600, atomic replace). A failure is logged, not raised:
    the database path that called it still works."""
    clean = [str(u) for u in urls]
    if cached_channels() == clean:
        return
    path = _cache_path()
    tmp = path.with_name(f".{CACHE_NAME}.tmp")
    try:
        token = mail_settings.encrypt(json.dumps(clean))
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(token)
        os.replace(tmp, path)
    except OSError:
        logger.warning("chat channel copy not written: a MongoDB outage cannot be announced in chat", exc_info=True)


def _post_text(alert: dict[str, Any]) -> tuple[str, str]:
    labels = alert.get("labels") or {}
    notes = alert.get("annotations") or {}
    title = str(notes.get("summary") or labels.get("alertname") or "Appliance alert")
    resolved = str(alert.get("status") or "") == "resolved"
    subject = f"[Amastan · System] {'Cleared: ' if resolved else ''}{title}"
    body = str(notes.get("description") or title)
    if resolved:
        body = f"Cleared: {title}"
    return subject, body


async def deliver(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """(HTTP status, body) for one Alertmanager webhook notification."""
    from . import chat

    alerts = [
        a for a in (payload.get("alerts") or [])
        if isinstance(a, dict) and (a.get("labels") or {}).get("delivery") == "direct"
    ][:MAX_ALERTS]
    if not alerts:
        return 200, {"status": "nothing_to_post", "posted": 0}
    urls = cached_channels()
    if urls is None:
        logger.warning("direct alert not posted: no readable copy of the chat channel list")
        return 503, {"status": "no_channel_copy", "posted": 0}
    if not urls:
        return 200, {"status": "no_channels", "posted": 0}
    posted = 0
    for alert in alerts:
        subject, body = _post_text(alert)
        try:
            ok = await asyncio.wait_for(asyncio.to_thread(chat._notify_sync, urls, subject, body), timeout=30)
        except Exception as exc:  # noqa: BLE001
            logger.warning("direct alert post failed: %s", type(exc).__name__)
            ok = False
        if not ok:
            return 503, {"status": "failed", "posted": posted}
        posted += 1
    return 200, {"status": "sent", "posted": posted}
