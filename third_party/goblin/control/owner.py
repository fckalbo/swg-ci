"""Session owner reuse (appliance / gateway open_for_user)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from . import db
from .appliance import owner_hash, owner_pepper
from .serialize import public_session
from .settings import Settings
from .tickets import TicketStore


def normalize_owner(raw: str | None) -> str | None:
    s = (raw or "").strip()
    return s or None


def reuse_running_session(
    *,
    settings: Settings,
    store: db.Database,
    tickets: TicketStore,
    owner: str | None,
    connect_builder: Callable[..., str],
) -> dict[str, Any] | None:
    norm = normalize_owner(owner)
    if not norm or not settings.goblin_appliance:
        return None
    digest = owner_hash(norm, key=owner_pepper(settings))
    row = db.find_running_by_owner_hash(store, digest)
    if row is None:
        return None
    sid = str(row["id"])
    now = datetime.now(timezone.utc)
    ticket_issue = tickets.issue(sid, now=now) if settings.goblin_proxy_enabled else None
    if settings.goblin_proxy_enabled:
        assert ticket_issue is not None
        connect_url = connect_builder(sid, ticket=ticket_issue.token)
        row = dict(row)
        row["connect_url"] = connect_url
    out = public_session(row, now=now)
    out["reused"] = True
    return out