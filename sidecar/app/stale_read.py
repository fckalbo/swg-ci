"""Health and the bell during a store outage, and the read-only console window (W6F-LABA-SIGNIN).

LABA-04 (Lab A S42, Mongo stopped): one 38-90 s Health answer, then 503 "Admin account store
temporarily unavailable" for Health and the bell. LABA-03 (S41, Redis stopped): 401 for both for the
whole outage, so the console looked signed out although the session survived.

This module has two parts.

1. Answers in seconds
---------------------
Health computes the two store rows live. When a store does not answer within
``HEALTH_BUDGET_SECONDS`` it serves the last good copy, marked ``stale_since`` (when that copy was
made), or, with no copy yet, a plain-words 503. A slow check with both stores up is waited for,
never replaced. The bell likewise: its last good list marked ``stale_since``, or a plain-words 503.
Copies are kept in a private folder (``SWG_STALE_READ_DIR``, mode 0700, files 0600, owner checked on
every read, so the sidecar's workers share them and nothing else can plant one); unset, they stay
in this process's memory.

2. The read-only window (the "READ-ONLY WINDOW" block at the end of this file)
-----------------------------------------------------------------------------
Allowed by founder ruling 2026-12-20, capped at 10 minutes (docs/security/hardening-r1.1.md,
section 12).

What stays readable, and to whom: only ``STALE_READ_PATHS``, only ``GET``: the console's session
probe, Health and the bell. Only for a browser session this sidecar fully checked (session in Redis,
account in Mongo, JWT, roles) less than ``STALE_READ_MAX_SECONDS`` ago and that has not ended
(sign-out, revoke, absolute lifetime, idle TTL as Redis held it). The identity it gets is the one
that check found, marked ``read_only_since``.

What stays closed (unchanged): every other route and method (all writes), every new sign-in, API
tokens, Bearer and Basic, the Grafana gate (``/api/auth/session-check`` reads every log stream) and
must-acknowledge sessions. A session signed out, revoked or changed while both stores answered is
forgotten here at once.

Security reasoning: a store outage cannot be used to gain anything: the lease only lets an
already-checked session read what it read a minute ago (Health rows, open alerts), never write, and
only for 10 minutes of wall clock that only moves forward from the check (a clock earlier than the
check or than the session's sign-in refuses the lease). The residual risk is a revocation done on
another sidecar during those 10 minutes: that session can keep reading Health and the alert list here
until the lease runs out. Leases hold no token, password or second-step secret; the file name is a
SHA-256 of the session id; they share part 1's private folder.

"""

from __future__ import annotations

import asyncio
import copy as _copy
import hashlib
import json
import logging
import os
import secrets
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from fastapi import Depends, HTTPException, Request, status

from . import config, database
from .auth import Identity, enforce_tenant_header_matches_identity

logger = logging.getLogger(__name__)

HEALTH_BUDGET_SECONDS = 6.0
INBOX_READ_SECONDS = 4.0
STORE_PING_SECONDS = 2.0
DIR_ENV = "SWG_STALE_READ_DIR"

# Per process: last good copies; with part 2, leases and when this process started answering read-only.
_process_memo: dict[str, Any] = {}


def _now() -> float:
    """Wall clock (tests replace it)."""
    return time.time()


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat() if ts else None


# --- private storage ---------------------------------------------------------------------------


def _safe_dir() -> Path | None:
    """The shared folder, or ``None`` when unset or not private to this user (then: memory only)."""
    raw = (os.environ.get(DIR_ENV) or "").strip()
    if not raw:
        return None
    d = Path(raw)
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
    except OSError:
        logger.warning("stale-read folder %s cannot be used", raw, exc_info=True)
        return None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        logger.warning("stale-read folder %s is not private to this user; not used", raw)
        return None
    return d


def _write(name: str, obj: dict[str, Any]) -> None:
    d = _safe_dir()
    if d is None:
        return
    tmp = d / f".{name}.{os.getpid()}.{secrets.token_hex(4)}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, separators=(",", ":"), default=str)
        os.replace(tmp, d / name)
    except OSError:
        logger.warning("stale-read write failed for %s", name, exc_info=True)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _read(name: str) -> dict[str, Any] | None:
    d = _safe_dir()
    if d is None:
        return None
    try:
        fd = os.open(d / name, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            return None
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    finally:
        if fd >= 0:
            os.close(fd)
    return data if isinstance(data, dict) else None


def _unlink(name: str) -> None:
    d = _safe_dir()
    if d is None:
        return
    try:
        os.unlink(d / name)
    except OSError:
        pass


def _memo(kind: str) -> dict[str, Any]:
    return _process_memo.setdefault(kind, {})


# --- last good copies -------------------------------------------------------------------------


def _save_copy(name: str, body: dict[str, Any]) -> None:
    item = {"saved_at": _now(), "body": body}
    _memo("copies")[name] = item
    _write(name, item)


def _load_copy(name: str) -> dict[str, Any] | None:
    item = _memo("copies").get(name) or _read(name)
    if not isinstance(item, dict) or not isinstance(item.get("body"), dict):
        return None
    return {"saved_at": item.get("saved_at"), "body": _copy.deepcopy(item["body"])}


async def _ping_row(name: str, cid: str, ping: Callable[[], Awaitable[Any]] | None) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        if ping is None:
            raise RuntimeError("not connected")
        await asyncio.wait_for(ping(), STORE_PING_SECONDS)
        st = "healthy"
    except Exception:  # noqa: BLE001
        st = "unhealthy"
    return {"name": name, "id": cid, "status": st, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2), "live": True}


async def _store_rows() -> list[dict[str, Any]]:
    redis = database.redis_client
    mongo = database.mongo_client
    return list(
        await asyncio.gather(
            _ping_row("Redis", "redis", redis.ping if redis is not None else None),
            _ping_row("MongoDB", "mongodb", (lambda: mongo.admin.command("ping")) if mongo is not None else None),
        )
    )


# How Health names a store that does not answer (the row labels on the Health page).
_STORE_WORDS = {"mongodb": "database", "redis": "policy cache"}


def _health_unavailable(down: list[dict[str, Any]]) -> HTTPException:
    """No copy to fall back on: say so in plain words, as the bell does, instead of waiting."""
    names = [_STORE_WORDS.get(str(r.get("id")), str(r.get("name") or "store")) for r in down]
    verb = "are" if len(names) > 1 else "is"
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=(
            f"Service status cannot be checked right now: the appliance {' and '.join(names)} {verb} not answering. "
            "Try again in a minute."
        ),
    )


async def _health_within_budget(compute: Callable[[Identity], Awaitable[Any]], principal: Identity) -> Any:
    task = asyncio.ensure_future(compute(principal))
    done, _pending = await asyncio.wait({task}, timeout=HEALTH_BUDGET_SECONDS)
    if not done:
        live = await _store_rows()
        down = [r for r in live if r["status"] != "healthy"]
        if down and not task.done():
            # A store does not answer: the check cannot finish soon. Never wait for it.
            task.cancel()
            kept = _load_copy("health")
            if kept is None:
                raise _health_unavailable(down)
            body = kept["body"]
            body["stale_since"] = body.get("checked_at") or _iso(kept["saved_at"])
            by_id = {r["id"]: r for r in live}
            rows = [by_id.pop(r.get("id"), r) for r in body.get("components") or []]
            body["components"] = rows + list(by_id.values())
            return body
    body = await task
    if isinstance(body, dict):
        _save_copy("health", body)
    return body


def system_health_route(router: Any, path: str) -> Callable[[Callable[..., Awaitable[Any]]], Callable[..., Awaitable[Any]]]:
    """Register GET ``path`` for ``compute``, answering within the budget during a store outage."""
    from .admin_identity import get_admin_identity

    def decorate(compute: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        async def route(principal: Identity = Depends(get_admin_identity)):
            return _mark_read_only(await _health_within_budget(compute, principal), principal)

        route.__name__ = compute.__name__
        route.__qualname__ = compute.__qualname__
        route.__doc__ = compute.__doc__
        route.__module__ = compute.__module__
        router.get(path)(route)
        return route

    return decorate


# --- bell ---------------------------------------------------------------------------------------

# list_items returns at most 200 rows (notifications/inbox.py:528) and a row (title, summary, what_to_do,
# Alertmanager labels, times) stays under 5 KiB, so 1 MiB holds a full page; a bigger body is not kept.
INBOX_COPY_MAX_BYTES = 1 << 20
INBOX_SWEEP_SECONDS = 60.0


def _inbox_user_tag(user_id: str) -> str:
    """The person's part of a copy name: hashed, so the user id is never part of a file name."""
    return hashlib.sha256(("inbox-user:" + user_id).encode("utf-8")).hexdigest()[:16]


def _inbox_copy_too_old(saved_at: Any, now: float) -> bool:
    """Older than the read-only lease window (or unreadable): never served, swept off the disk."""
    try:
        return now - float(saved_at) > STALE_READ_MAX_SECONDS
    except (TypeError, ValueError):
        return True


def _drop_copy(name: str) -> None:
    _memo("copies").pop(name, None)
    _unlink(name)


def _sweep_inbox_copies(now: float) -> None:
    """At most once a minute: delete the bell copies older than the lease window."""
    last = _process_memo.get("inbox_swept_at")
    if last is not None and 0 <= now - float(last) < INBOX_SWEEP_SECONDS:
        return
    _process_memo["inbox_swept_at"] = now
    copies = _memo("copies")
    for name in [n for n, item in copies.items() if n.startswith("inbox-") and _inbox_copy_too_old(item.get("saved_at"), now)]:
        copies.pop(name, None)
    d = _safe_dir()
    if d is None:
        return
    for path in d.glob("inbox-*"):
        item = _read(path.name)
        if item is None or _inbox_copy_too_old(item.get("saved_at"), now):
            _unlink(path.name)


def _save_inbox_copy(name: str, body: dict[str, Any]) -> None:
    now = _now()
    _sweep_inbox_copies(now)
    size = len(json.dumps(body, separators=(",", ":"), default=str).encode("utf-8"))
    if size > INBOX_COPY_MAX_BYTES:
        # Not kept: an older, smaller copy would no longer be the last good list either.
        logger.warning("stale-read: bell list of %d bytes not kept (limit %d)", size, INBOX_COPY_MAX_BYTES)
        _drop_copy(name)
        return
    _save_copy(name, body)


def _load_inbox_copy(name: str, scope: Any) -> dict[str, Any] | None:
    kept = _load_copy(name)
    if kept is None:
        return None
    if _inbox_copy_too_old(kept.get("saved_at"), _now()):
        _drop_copy(name)
        return None
    if kept["body"].get("scope") != scope:
        return None
    return kept


async def read_inbox(
    states: list[str],
    principal: Identity,
    *,
    categories: list[str] | None, hidden: tuple[str, ...] = (),
    user_id: str,
    include_snoozed: bool,
) -> dict[str, Any]:
    """The bell's list in seconds, scoped as the route asks (W8 ``scope.categories_for``, ``hidden_for``): the read
    is waited for at most ``INBOX_READ_SECONDS``. A read that fails gives this scope's and this
    person's last good copy, marked ``stale_since``, or a plain 503 when there is none. Read-only:
    the background loop syncs Alertmanager into the inbox, never this GET.

    A copy is kept only for a session with a user id, up to ``INBOX_COPY_MAX_BYTES``, and served only
    within the lease window and for the same scope (review3, 2026-12-21)."""
    from .notifications import inbox

    scope = "all" if categories is None else list(categories)
    # One copy per scope (with its hidden categories), person and snooze view: never another role's rows
    # (or read marks) or person's. Hashed so the user id never becomes part of a file name. No user id, no copy:
    # every such session would share it (fresh answer or 503 only).
    name = None
    if user_id:
        key = json.dumps([scope, sorted(set(hidden)), user_id, bool(include_snoozed)], separators=(",", ":"))
        name = (
            f"inbox-{_inbox_user_tag(user_id)}-" + "-".join(sorted(set(states))) + "-"
            + hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
        )
    try:
        body = await asyncio.wait_for(
            inbox.list_items(
                states=states, categories=categories, hidden=hidden, user_id=user_id, include_snoozed=include_snoozed
            ),
            INBOX_READ_SECONDS,
        )
    except Exception as exc:  # noqa: BLE001 — database down or slow
        kept = _load_inbox_copy(name, scope) if name else None
        if kept is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="The alert list cannot be read right now: the appliance database is not answering. Try again in a minute.",
            ) from exc
        body = kept["body"]
        body["stale_since"] = _iso(kept["saved_at"])
    else:
        if isinstance(body, dict):
            body = dict(body)
            body["scope"] = scope
            if name and body.get("available") is not False:
                _save_inbox_copy(name, body)
    return _mark_read_only(body, principal)


# ==============================================================================================
# READ-ONLY WINDOW (part 2). Founder ruling 2026-12-20: allowed, capped at 10 minutes.
# ==============================================================================================

# /admin/notifications/inbox/summary is left out on purpose: the badge reads /inbox; move both together.
STALE_READ_PATHS = frozenset({"/admin/auth-check", "/api/dashboard/system-health", "/admin/notifications/inbox"})
STALE_READ_MAX_SECONDS = 600
LEASE_REFRESH_SECONDS = 60


def _lease_name(session_id: str) -> str:
    return "lease-" + hashlib.sha256(session_id.encode("utf-8")).hexdigest()


async def _session_seconds_left(session_id: str) -> float | None:
    """Idle TTL Redis holds for the session key; ``None`` when it cannot be read (no lease then)."""
    from .admin_session import _session_redis_key

    try:
        ttl = await asyncio.wait_for(database.redis_client.ttl(_session_redis_key(session_id)), 1.0)
    except Exception:  # noqa: BLE001 — fail closed: no lease
        return None
    try:
        ttl = float(ttl)
    except (TypeError, ValueError):
        return None
    return ttl if ttl > 0 else None


async def remember(session_id: str, identity: Identity, session: dict[str, Any]) -> None:
    """After a full check passed: keep (at most once a minute) what a read-only answer may use."""
    _process_memo.pop("read_only_since", None)
    claims = identity.claims or {}
    if claims.get("must_acknowledge_recovery"):
        forget(session_id)
        return
    name = _lease_name(session_id)
    now = _now()
    have = _memo("leases").get(name)
    if have and now - float(have.get("verified_at") or 0) < LEASE_REFRESH_SECONDS:
        return
    left = await _session_seconds_left(session_id)
    if left is None:
        return
    ends = min(now + left, float(session["created_at"]) + config.ADMIN_SESSION_MAX_AGE_SECONDS)
    lease = {
        "v": 1,
        "user_id": str(identity.user_id),
        "display_name": str(claims.get("display_name") or identity.user_id),
        "tenant_id": (identity.tenant_id or "global").strip() or "global",
        "roles": [str(r) for r in (identity.roles or [])],
        "method": str(session.get("method") or ""),
        "created_at": float(session["created_at"]),
        "verified_at": now,
        "ends_at": ends,
    }
    _memo("leases")[name] = lease
    _write(name, lease)


def forget(session_id: str) -> None:
    """Sign-out, end or change of one session."""
    if not session_id:
        return
    name = _lease_name(session_id)
    _memo("leases").pop(name, None)
    _unlink(name)


def forget_user(user_id: str) -> None:
    """Revoke of every session of a user (delete, demote, lock, password reset)."""
    leases = _memo("leases")
    for name in [n for n, lease in leases.items() if lease.get("user_id") == user_id]:
        leases.pop(name, None)
    # ... and that person's bell copies (their rows, read marks and snoozes).
    mine = f"inbox-{_inbox_user_tag(user_id)}-" if user_id else None
    if mine:
        copies = _memo("copies")
        for name in [n for n in copies if n.startswith(mine)]:
            copies.pop(name, None)
    d = _safe_dir()
    if d is None:
        return
    for path in d.glob("lease-*"):
        lease = _read(path.name)
        if lease is None or lease.get("user_id") == user_id:
            _unlink(path.name)
    if mine:
        for path in d.glob(mine + "*"):
            _unlink(path.name)


def _lease(session_id: str) -> dict[str, Any] | None:
    name = _lease_name(session_id)
    return _memo("leases").get(name) or _read(name)


def read_only_identity(request: Request) -> Identity | None:
    """The identity of an already-checked session for an allowed read, during a store outage."""
    outage = getattr(request.state, "session_store_outage", None)
    if not outage or request.method != "GET" or request.url.path not in STALE_READ_PATHS:
        return None
    if not config.ADMIN_SESSION_COOKIE:
        return None
    session_id = (request.cookies.get(config.ADMIN_SESSION_COOKIE_NAME) or "").strip()
    if not session_id:
        return None
    lease = _lease(session_id)
    if not lease or lease.get("v") != 1:
        return None
    now = _now()
    try:
        verified = float(lease["verified_at"])
        created = float(lease["created_at"])
        ends = float(lease["ends_at"])
    except (KeyError, TypeError, ValueError):
        return None
    # Round 2 (review P4): a wall clock stepped back would stretch the window, so "now" earlier than
    # the check or the sign-in refuses the lease (fail closed: 401, as before W6F). No tolerance:
    # the lease is written and read on this host's clock, so any "earlier" is a step back (or a
    # session stamped by a clock ahead of this one), and refusing only costs the read-only answer.
    if now < verified or now < created:
        return None
    if now - verified > STALE_READ_MAX_SECONDS or now >= ends:
        return None
    since = _process_memo.setdefault("read_only_since", now)
    identity = Identity(
        tenant_id=str(lease.get("tenant_id") or "global"),
        user_id=str(lease["user_id"]),
        claims={
            "sub": str(lease["user_id"]),
            "session_method": lease.get("method"),
            "display_name": lease.get("display_name") or lease["user_id"],
            "must_acknowledge_recovery": False,
            "read_only_since": _iso(since),
        },
        roles=[str(r) for r in (lease.get("roles") or [])],
    )
    enforce_tenant_header_matches_identity(request, identity)
    logger.info(
        "console read-only answer during a %s outage: user=%s path=%s", outage, identity.user_id, request.url.path
    )
    return identity


def _mark_read_only(body: Any, principal: Identity | None) -> Any:
    since = ((principal.claims or {}) if principal is not None else {}).get("read_only_since")
    if since and isinstance(body, dict):
        body = dict(body)
        body["read_only_since"] = since
    return body
