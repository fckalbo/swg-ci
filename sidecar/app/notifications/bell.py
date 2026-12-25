"""The bell's one source of truth (W8 R4, spec §8): ``GET /admin/notifications/inbox/summary``.

The badge, the bell panel and the dashboard "Alerts open" read the same answer. It is read-only: no
sync job runs here (the background loop in ``inbox.background_alertmanager_sync_task`` does them), and an
answer is kept 10 s in this process per scope and person, so every console polling every 30 s costs at
most one small Mongo read each.

- ``counts.open``: open problems by severity in this person's scope (the box's truth: snooze and read do
  not change it). ``counts.badge`` = critical + warning (info is a dot, not a number).
- ``mine``: this person's unread and snoozed rows.
- ``top``: up to 20 open or acknowledged rows, worst first, without this person's snoozed rows. No labels.
- ``as_of``: when the background loop last ran every check; ``unchecked_checks``: the checks that did not
  answer (or never ran, or not lately), so an empty bell never claims "all clear" on its own.
- ``available: false`` (no database): ``counts`` is null, never a fake zero.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

from . import inbox, personal
from .scope import mongo_filter, scope_key

CACHE_SECONDS = 10.0
TOP_LIMIT = 20
_SCAN_LIMIT = 2000
SEVERITIES = ("critical", "warning", "info")
_RANK = {"critical": 0, "warning": 1, "info": 2}
_TOP_FIELDS = ("title", "summary", "what_to_do", "severity", "category", "source", "state", "count",
               "first_seen", "last_seen", "acked_by", "link")

_cache: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}


def clear_cache() -> None:
    _cache.clear()


def _iso(v: Any) -> Any:
    return v.isoformat() if isinstance(v, datetime) else v


async def summary(*, categories: list[str] | None, user_id: str, hidden: tuple[str, ...] = ()) -> dict[str, Any]:
    key = (scope_key(categories, hidden), user_id)
    hit = _cache.get(key)
    now_m = time.monotonic()
    if hit is not None and now_m - hit[0] < CACHE_SECONDS:
        return hit[1]
    out = await _build(categories=categories, user_id=user_id, hidden=hidden)
    if out.get("available"):
        _cache[key] = (now_m, out)
    return out


async def _build(*, categories: list[str] | None, user_id: str, hidden: tuple[str, ...] = ()) -> dict[str, Any]:
    coll = inbox._coll()
    scope = "all" if categories is None else list(categories)
    if coll is None:
        return {"available": False, "as_of": None, "stale": True, "scope": scope, "counts": None,
                "mine": None, "top": [], "unchecked_checks": []}
    flt = {"state": {"$in": [inbox.OPEN, inbox.ACKED]}, **mongo_filter(categories, hidden)}
    rows = await coll.find(flt).sort("last_seen", -1).limit(_SCAN_LIMIT).to_list(length=_SCAN_LIMIT)

    # Counts come from the list's uncapped aggregate, not from the capped row scan above (that only feeds top).
    open_counts = dict.fromkeys(SEVERITIES, 0)
    by_category: dict[str, dict[str, int]] = {}
    acked = 0
    for state, cat, sev, n in await inbox.scoped_counts(coll, mongo_filter(categories, hidden)):
        bucket = by_category.setdefault(cat, {**dict.fromkeys(SEVERITIES, 0), "acked": 0})
        if state == inbox.ACKED:
            acked += n
            bucket["acked"] += n
            continue
        if sev in open_counts:
            open_counts[sev] += n
            bucket[sev] += n

    ids = [str(r["_id"]) for r in rows]
    reads = await personal.read_map(user_id, ids)
    snoozed = await personal.snoozed_map(user_id)
    unread = sum(1 for r in rows if personal.is_unread(r, reads.get(str(r["_id"]))))
    visible = [r for r in rows if str(r["_id"]) not in snoozed]
    visible.sort(key=lambda r: (_RANK.get(str(r.get("severity")), 3), r.get("state") == inbox.ACKED))
    top = []
    for r in visible[:TOP_LIMIT]:
        item = {f: _iso(r.get(f)) for f in _TOP_FIELDS if r.get(f) is not None}
        item["id"] = r["_id"]
        item["read"] = not personal.is_unread(r, reads.get(str(r["_id"])))
        if r.get("category") == "rules":  # W11 s4 D1: per person (the cache key holds user_id), never stored
            item["made_by_viewer"] = bool(user_id) and (r.get("labels") or {}).get("given_by") == user_id
        top.append(item)

    as_of, unchecked = await inbox.sync_status()
    stale = as_of is None or (datetime.now(UTC) - as_of).total_seconds() > inbox.STALE_AFTER_SECONDS
    return {
        "available": True,
        "as_of": _iso(as_of),
        "stale": stale,
        "scope": scope,
        "counts": {
            "open": open_counts,
            "badge": open_counts["critical"] + open_counts["warning"],
            "acked": acked,
            "by_category": by_category,
        },
        "mine": {"unread": unread, "snoozed": sum(1 for i in ids if i in snoozed)},
        "top": top,
        "unchecked_checks": unchecked,
    }
