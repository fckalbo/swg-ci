"""W11 slice 4 round 2b: D1, "a person was given more than their group" (``w11-backend-shapes-w8-frames.md`` §6).

A person-scoped ``allow`` or ``rbi`` rule raises one inbox item when no group of the person and nothing in the
everyone layer opens the same target at least as far (CTO Q-D: whichever path made it; ``labels.rule_source``
names the path). On this branch the only path is the s4 create and update (``rules.py``).

What is read, and when:

- before the trail row (:func:`read_before`, bounded): the person's groups through the seam
  (``person_groups.read``: the member-index adapter, W11 M6) and the everyone layer (:func:`_everyone_covers`);
- inside the write's own transaction (``rules.py``): the group rules for the same target, judged by
  :func:`group_covers`, then :func:`record` writes the exception document (``identity_rule_exceptions``);
- after the commit, inside the guarded change: :func:`project` shows it in the bell (``notifications.inbox``).

Fail closed everywhere: groups that cannot be read, an everyone layer that cannot be read, or a part of it that
cannot tell an admin's entry from a seeded one, all count as "no cover", so the item is raised and the write is
kept (CTO 2b-1, Q2). An inbox that does not answer leaves ``inbox_pending`` on the document and the sweep
(:func:`sweep_task`, leader only) shows it later: a save never loses its item.

Cover (lead Q1): ``allow`` covers a person ``allow`` or ``rbi``; ``rbi`` covers ``rbi``.

- Group: an active group rule on the same kind and value whose subject is one of the person's ``allow_groups``
  (objectGUIDs on both sides); for a host, the group rule includes subdomains or the person rule does not; it lasts
  at least as long (no end, or an end at or after the person rule's end).
- Everyone (CTO Q2): only what an admin made. An allow-list entry counts when its host (or www sibling) is in
  ``swg:whitelist:manual`` (``whitelist_manager.note_manual_whitelist``) and the list still holds it
  (``policy.repository.is_whitelisted``); a seeded or Tranco entry never counts. An override counts
  (``policy.repository.get_override``; its only writer is the admin override route). Suffix allows and wildcard
  bases never count: they cannot tell an admin's approval from a built-in or a learned one. Categories have no
  everyone allow (block lists only), and a "subdomains included" person rule has no exact-host cover.

The exception document (``_id`` = the rule id) keeps the item after the rule is gone (rules are hard-deleted).
A target change, or a widening of an acknowledged exception (``rbi`` → ``allow``, a later end, the end removed),
is a new exception: the document is archived as ``{rule_id}#{generation}`` and ``generation + 1`` is raised on
the same inbox key (reopened, its acknowledgement gone). The ends (expiry by the sweep, an update to block or
monitor or that a group now covers, a delete) mark an unacknowledged item ``ended_unacked`` (severity ``info``,
still open). The admin trail has no retention window on this branch, so the sweep prunes nothing.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException, Request
from prometheus_client import Counter
from pymongo import ReturnDocument

from .. import database
from ..api_tokens import require_interactive_session
from ..auth import Identity, get_tenant_key
from ..notifications import inbox
from ..util.timezone import ms_to_iso_utc
from . import person_groups
from .person_groups import PersonGroups

if TYPE_CHECKING:
    from .rules import IdentityRule

logger = logging.getLogger(__name__)

NAME = "rules.more_than_group"
NAME_IMPORT = "rules.more_than_group.import"
SOURCE = "identity_rules"
ACK_ACTION = "identity_rule.more_than_group.acknowledged"
D1_VERDICTS = frozenset({"allow", "rbi"})
#: Lead Q1: the person verdicts a group or everyone verdict covers (at least as open).
COVERS: dict[str, frozenset[str]] = {"allow": frozenset({"allow", "rbi"}), "rbi": frozenset({"rbi"})}
#: ``labels.rule_source`` by the rule's ``source`` (CTO Q-D). Timed access has no person scope yet (slice 7).
RULE_SOURCES = {"manual": "rule", "approval": "approval", "import": "import"}
EVERYONE_TIMEOUT_SECONDS = 2.0
PROJECT_TIMEOUT_SECONDS = 2.0
STORE_TIMEOUT_SECONDS = 5.0
SWEEP_SECONDS = 60
SWEEP_BATCH = 200

swg_identity_rules_d1_unreadable_total = Counter(
    "swg_identity_rules_d1_unreadable_total",
    "D1 checks where a part could not be read (the item is raised, the write kept), by part",
    ["part"],
)
for _part in ("groups", "everyone"):
    swg_identity_rules_d1_unreadable_total.labels(part=_part)
swg_identity_rules_d1_inbox_failed_total = Counter(
    "swg_identity_rules_d1_inbox_failed_total",
    "D1 exceptions not shown in the bell on the first try (inbox_pending kept; the sweep shows them)",
)


def inbox_key(rule_id: str) -> str:
    return f"{NAME}:{rule_id}"


def applies(scope: Any, verdict: Any, status: Any = "active") -> bool:
    """D1 looks at active person-scoped allow and rbi rules only."""
    return scope == "person" and verdict in D1_VERDICTS and status == "active"


def _now_ms() -> int:
    return int(time.time() * 1000)


def _iso(ms: Any) -> str | None:
    if not isinstance(ms, int) or isinstance(ms, bool):
        return None
    try:
        return ms_to_iso_utc(ms)
    except ValueError:
        return None


def display_name(principal: Identity) -> str:
    claims = getattr(principal, "claims", None) or {}
    return str(claims.get("preferred_username") or principal.user_id or "")


# --- before the trail row -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Pre:
    """What :func:`read_before` read: the person's groups and whether the everyone layer covers the target."""

    groups: PersonGroups
    everyone_covers: bool


async def read_before(tenant: str, *, subject: str, target: dict[str, Any], verdict: str) -> Pre:
    groups, everyone = await asyncio.gather(
        person_groups.read(tenant, subject), _everyone_covers(tenant, target, verdict)
    )
    if not groups.readable:
        swg_identity_rules_d1_unreadable_total.labels(part="groups").inc()
    return Pre(groups=groups, everyone_covers=everyone)


class _Unreadable(Exception):
    """A part of the everyone layer could not be read."""


async def _manual_allow(tenant: str, host: str) -> bool:
    """An admin-made allow-list entry for the host (CTO Q2): marked in ``swg:whitelist:manual`` (the key of
    ``whitelist_manager._wl_keys``), read strictly, and still on the list (``is_whitelisted`` True)."""
    from .. import redis_call as rc
    from ..classifier_utils import www_alias_hosts
    from ..policy import repository

    manual_key = get_tenant_key("swg:whitelist:manual", tenant_id=tenant)
    try:
        marked = False
        for alias in www_alias_hosts(host):
            if await rc.redis_call(database.redis_client.sismember, manual_key, alias):
                marked = True
                break
    except Exception as exc:  # noqa: BLE001 - Redis down, breaker open, an error: cannot tell, not cover
        raise _Unreadable("manual") from exc
    if not marked:
        return False
    listed = await repository.is_whitelisted(f"http://{host}/", tenant_id=tenant)
    if listed is rc.CIRCUIT_OPEN:
        raise _Unreadable("allow_list")
    return listed is True


async def _override(tenant: str, host: str) -> str | None:
    from .. import redis_call as rc
    from ..policy import repository

    value = await repository.get_override(f"http://{host}/", tenant_id=tenant)
    if value is rc.CIRCUIT_OPEN:
        raise _Unreadable("override")
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return value if isinstance(value, str) else None


async def _everyone_covers(tenant: str, target: dict[str, Any], verdict: str) -> bool:
    """Whether an admin-made everyone rule opens this exact host at least as far. Any part that cannot be read,
    or the bound, counts as no cover (the item is raised)."""
    if target.get("kind") != "host" or target.get("subdomains"):
        return False
    host = str(target.get("value") or "")
    try:
        manual, override = await asyncio.wait_for(
            asyncio.gather(_manual_allow(tenant, host), _override(tenant, host), return_exceptions=True),
            EVERYONE_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        manual = override = _Unreadable("timeout")
    unreadable = False
    covered = False
    if isinstance(manual, BaseException):
        unreadable = True
    elif manual is True and verdict in COVERS["allow"]:
        covered = True
    if isinstance(override, BaseException):
        unreadable = True
    elif override in COVERS and verdict in COVERS[override]:
        covered = True
    if unreadable:
        swg_identity_rules_d1_unreadable_total.labels(part="everyone").inc()
        logger.warning("identity_rules D1: the everyone layer could not be read in full; the item is raised")
    return covered


# --- inside the write's transaction -------------------------------------------------------------------------


def group_covers(
    candidates: Iterable["IdentityRule"],
    *,
    target: dict[str, Any],
    verdict: str,
    until: int | None,
    allow_groups: frozenset[str],
    now_ms: int,
) -> bool:
    """Whether one of ``candidates`` (stored rules, read in the transaction) covers the person rule."""
    for g in candidates:
        if g.scope != "group" or not g.active_at(now_ms) or g.subject not in allow_groups:
            continue
        if g.target_kind != target.get("kind") or g.target_value != target.get("value"):
            continue
        if target.get("kind") == "host" and target.get("subdomains") and not g.subdomains:
            continue
        if verdict not in COVERS.get(g.verdict or "", frozenset()):
            continue
        if g.expires_at is not None and (until is None or g.expires_at < until):
            continue  # a timed group rule counts only if it lasts at least as long
        return True
    return False


@dataclass
class Outcome:
    """What :func:`record` did: for the trail's completed row and the projection after the commit."""

    applies: bool = False
    more_than_group: bool = False
    groups: list[dict[str, str]] = field(default_factory=list)
    groups_unreadable: bool = False
    #: The rule's ``ack`` must be cleared (a new exception was raised).
    reset_rule_ack: bool = False
    #: The exception document to show in the bell after the commit, if any.
    project: dict[str, Any] | None = None

    def trail(self) -> dict[str, Any]:
        """Shapes §6: create and update rows say ``more_than_group`` and ``groups[]`` (no person name)."""
        if not self.applies:
            return {}
        return {
            "more_than_group": self.more_than_group,
            "groups": [dict(g) for g in self.groups],
            "groups_unreadable": self.groups_unreadable,
        }

    async def publish(self) -> None:
        if self.project is not None:
            await project(self.project)


def _group_list(groups: PersonGroups) -> list[dict[str, str]]:
    if not groups.readable:
        return []
    return [{"ref": ref, "name": name} for ref, name in sorted(groups.groups, key=lambda g: (g[1].casefold(), g[0]))]


def _widened(current: dict[str, Any], rule: dict[str, Any]) -> bool:
    if current.get("verdict") == "rbi" and rule.get("verdict") == "allow":
        return True
    old, new = current.get("until"), rule.get("expires_at")
    return old is not None and (new is None or new > old)


def _target_changed(current: dict[str, Any], rule: dict[str, Any]) -> bool:
    target = rule.get("target") or {}
    return (current.get("target_kind"), current.get("target"), bool(current.get("subdomains"))) != (
        target.get("kind"),
        target.get("value"),
        bool(target.get("subdomains")),
    )


async def record(
    exceptions: Any,
    session: Any,
    *,
    tenant: str,
    rule_id: str,
    rule: dict[str, Any] | None,
    pre: Pre | None,
    covered: bool,
    now_ms: int,
    actor: tuple[str, str],
) -> Outcome:
    """Bring the exception document in line with the rule as this write leaves it (``rule`` None: deleted).

    Runs inside the write's transaction, so the document and the rule commit together or not at all.
    ``actor`` is ``(user_id, display name)`` of the caller; the item's ``given_by`` stays the rule's.
    """
    current = await exceptions.find_one({"_id": rule_id, "tenant_id": tenant}, session=session)
    relevant = rule is not None and applies(rule.get("scope"), rule.get("verdict"), rule.get("status"))
    out = Outcome(applies=relevant)
    if relevant and pre is not None:
        out.groups = _group_list(pre.groups)
        out.groups_unreadable = not pre.groups.readable
    out.more_than_group = relevant and not covered
    if not out.more_than_group:
        if current is not None and current.get("ended_at") is None:
            unacked = current.get("ack") is None
            token = uuid.uuid4().hex
            changes = {"ended_at": now_ms, "updated_at": now_ms, "inbox_pending": unacked, "pending_token": token}
            await exceptions.find_one_and_update(
                {"_id": rule_id, "tenant_id": tenant, "generation": current.get("generation")},
                {"$set": changes},
                session=session,
            )
            if unacked:  # an acknowledged item is untouched by an end
                out.project = {**current, **changes}
        return out

    assert rule is not None and pre is not None
    target = rule.get("target") or {}
    given_by = str(rule.get("given_by") or "")
    if current is not None and current.get("given_by") == given_by:
        given_by_name = current.get("given_by_name")
    else:
        given_by_name = actor[1] if actor[0] == given_by else None
    fields: dict[str, Any] = {
        "tenant_id": tenant,
        "rule_id": rule_id,
        "person_key": rule.get("subject"),
        "person": pre.groups.person_name,
        "groups": out.groups,
        "groups_unreadable": out.groups_unreadable,
        "groups_reason": None if pre.groups.readable else pre.groups.reason,
        "given_by": given_by,
        "given_by_name": given_by_name,
        "target_kind": target.get("kind"),
        "target": target.get("value"),
        "subdomains": bool(target.get("subdomains")),
        "verdict": rule.get("verdict"),
        "until": rule.get("expires_at"),
        "rule_source": RULE_SOURCES.get(str(rule.get("source") or ""), "rule"),
        "updated_at": now_ms,
        "archived_at": None,
        "inbox_pending": True,
        "pending_token": uuid.uuid4().hex,
    }
    if current is None:
        doc = {"_id": rule_id, **fields, "generation": 1, "raised_at": now_ms, "ended_at": None, "ack": None,
               "reopen": False}
        await exceptions.insert_one(doc, session=session)
    elif current.get("ended_at") is not None or _target_changed(current, rule) or (
        current.get("ack") is not None and _widened(current, rule)
    ):
        generation = int(current.get("generation") or 1)
        archived = {**current, "_id": f"{rule_id}#{generation}", "archived_at": now_ms, "inbox_pending": False}
        await exceptions.insert_one(archived, session=session)
        doc = {"_id": rule_id, **fields, "generation": generation + 1, "raised_at": now_ms, "ended_at": None,
               "ack": None, "reopen": True}
        await _set_current(exceptions, session, tenant, rule_id, generation, doc)
        out.reset_rule_ack = True
    else:  # the same exception: its labels follow the rule (an unacknowledged widening, a narrowing)
        doc = {**current, **fields, "reopen": bool(current.get("reopen"))}
        await _set_current(exceptions, session, tenant, rule_id, current.get("generation"), doc)
    out.project = doc
    return out


async def _set_current(exceptions: Any, session: Any, tenant: str, rule_id: str, generation: Any, doc: dict) -> None:
    res = await exceptions.find_one_and_update(
        {"_id": rule_id, "tenant_id": tenant, "generation": generation},
        {"$set": {k: v for k, v in doc.items() if k != "_id"}},
        session=session,
    )
    if res is None:  # changed since it was read in this transaction: abort (cannot happen under the write lock)
        raise HTTPException(status_code=503, detail={"code": "store_unavailable"})


# --- the bell -----------------------------------------------------------------------------------------------


def ack_out(ack: Any) -> dict[str, Any] | None:
    """The fixed ``ack`` object as the API shows it (``at`` in ISO-8601 UTC)."""
    if not isinstance(ack, dict):
        return None
    return {
        "by": ack.get("by"),
        "by_name": ack.get("by_name"),
        "at": _iso(ack.get("at")),
        "self_acknowledged": bool(ack.get("self_acknowledged")),
        "acknowledged_after_end": bool(ack.get("acknowledged_after_end")),
    }


def labels(doc: dict[str, Any]) -> dict[str, Any]:
    """The inbox row's labels, rebuilt whole from the document (the inbox replaces labels on every upsert)."""
    groups = list(doc.get("groups") or [])
    unreadable = bool(doc.get("groups_unreadable"))
    first = groups[0] if groups and not unreadable else None
    ack = doc.get("ack") if isinstance(doc.get("ack"), dict) else None
    ended = doc.get("ended_at")
    out: dict[str, Any] = {
        "rule_id": doc.get("rule_id"),
        "person_key": doc.get("person_key"),
        "person": doc.get("person"),
        "group_ref": first["ref"] if first else None,
        "group": first["name"] if first else None,
        "groups_more": None if unreadable else max(len(groups) - 1, 0),
        "groups_unreadable": unreadable,
        "given_by": doc.get("given_by"),
        "given_by_name": doc.get("given_by_name"),
        "target_kind": doc.get("target_kind"),
        "target": doc.get("target"),
        "verdict": doc.get("verdict"),
        "until": _iso(doc.get("until")),
        "rule_source": doc.get("rule_source"),
        "ended_unacked": ended is not None and ack is None,
        "ended_at": _iso(ended),
    }
    if ack is not None:
        out["acknowledged_by_name"] = ack.get("by_name")
        out["self_acknowledged"] = bool(ack.get("self_acknowledged"))
        out["acknowledged_after_end"] = bool(ack.get("acknowledged_after_end"))
    return out


def severity(doc: dict[str, Any]) -> str:
    return "info" if doc.get("ended_at") is not None else "warning"


async def project(doc: dict[str, Any]) -> bool:
    """Show the exception in the bell: reopen the row for a new exception, upsert it from the document,
    acknowledge it when the document is. Bounded and never raises; False keeps ``inbox_pending``."""
    key = inbox_key(str(doc.get("rule_id")))
    if database.mongo_collection is None:
        swg_identity_rules_d1_inbox_failed_total.inc()
        logger.warning("identity_rules D1: no inbox; the item is kept pending for the sweep")
        return False

    async def run() -> None:
        if doc.get("reopen"):
            await inbox.resolve(key)
        await inbox.upsert_firing(key, source=SOURCE, name=NAME, severity=severity(doc), summary="", labels=labels(doc))
        ack = doc.get("ack")
        if isinstance(ack, dict) and ack.get("by"):
            await inbox.acknowledge(key, user_id=str(ack["by"]))

    try:
        await asyncio.wait_for(run(), PROJECT_TIMEOUT_SECONDS)
    except Exception as exc:  # noqa: BLE001 - the inbox is down or slow: the sweep shows it later
        swg_identity_rules_d1_inbox_failed_total.inc()
        logger.warning("identity_rules D1: inbox not updated (%s); kept pending", type(exc).__name__)
        return False
    from ..notifications import bell

    bell.clear_cache()
    exceptions = database.identity_rule_exceptions_collection
    if exceptions is not None and doc.get("pending_token"):
        try:
            await asyncio.wait_for(
                exceptions.update_one(
                    {"_id": doc["_id"], "pending_token": doc["pending_token"]},
                    {"$set": {"inbox_pending": False, "reopen": False}},
                ),
                STORE_TIMEOUT_SECONDS,
            )
        except Exception as exc:  # noqa: BLE001 - shown; the sweep shows it again (idempotent)
            logger.warning("identity_rules D1: shown but still marked pending (%s)", type(exc).__name__)
    return True


# --- acknowledge --------------------------------------------------------------------------------------------


class AlreadyAcknowledged(HTTPException):
    """Another acknowledge of this exception committed first (the route answers ``already: true``)."""

    def __init__(self) -> None:
        super().__init__(status_code=409, detail={"code": "already_acknowledged"})


def make_ack(doc: dict[str, Any], *, user_id: str, by_name: str, now_ms: int) -> dict[str, Any]:
    """The fixed ``ack`` object (field names fixed 24 Dec): stored ``at`` in ms."""
    until = doc.get("until")
    after_end = doc.get("ended_at") is not None or (isinstance(until, int) and until <= now_ms)
    return {
        "by": user_id,
        "by_name": by_name,
        "at": now_ms,
        "self_acknowledged": bool(user_id) and user_id == doc.get("given_by"),
        "acknowledged_after_end": after_end,
    }


def ack_trail(doc: dict[str, Any], ack: dict[str, Any]) -> dict[str, Any]:
    """The audit row's details, fixed: ``{rule_id, rule_ids[], count, person_key, self_acknowledged,
    acknowledged_after_end}``."""
    rule_id = doc.get("rule_id")
    return {
        "rule_id": rule_id,
        "rule_ids": [rule_id],
        "count": 1,
        "person_key": doc.get("person_key"),
        "self_acknowledged": ack["self_acknowledged"],
        "acknowledged_after_end": ack["acknowledged_after_end"],
    }


async def set_ack(exceptions: Any, session: Any, *, tenant: str, current: dict[str, Any], ack: dict[str, Any]):
    """Inside the acknowledge's transaction: set ``ack`` where it is still absent on this generation."""
    changes = {"ack": ack, "updated_at": ack["at"], "inbox_pending": True, "pending_token": uuid.uuid4().hex}
    doc = await exceptions.find_one_and_update(
        {"_id": current["_id"], "tenant_id": tenant, "generation": current.get("generation"), "ack": None},
        {"$set": changes},
        return_document=ReturnDocument.AFTER,
        session=session,
    )
    if doc is not None:
        return doc
    still = await exceptions.find_one({"_id": current["_id"], "tenant_id": tenant}, session=session)
    if still is not None and still.get("ack") is not None and still.get("generation") == current.get("generation"):
        raise AlreadyAcknowledged()
    raise HTTPException(
        status_code=409,
        detail={"code": "exception_changed", "message": "This item changed since it was read; reload it."},
    )


async def acknowledge_from_bell(item_id: str, *, request: Request, principal: Identity) -> dict[str, Any]:
    """The bell's ``/inbox/{id}/ack`` on a rules row: the rule acknowledge itself (one action, one audit row,
    no ``notification.acknowledged`` row). Imports have no route on this branch: their key is 404."""
    require_interactive_session(principal)
    name, _sep, ref = item_id.partition(":")
    if name != NAME or not ref:
        raise HTTPException(status_code=404, detail="no open notification with this id")
    from .rules import acknowledge_more_than_group

    out = await acknowledge_more_than_group(ref, request=request, principal=principal)
    return {"id": item_id, "state": inbox.ACKED, "already": bool(out.get("already"))}


# --- the sweep (leader only) --------------------------------------------------------------------------------


async def sweep_once(*, now_ms: int | None = None) -> dict[str, int]:
    """End the unacknowledged exceptions whose rule has expired, and show the pending ones. Bounded (a batch
    each, every store call timed); one failing row does not stop the others; running it twice changes nothing.
    Prunes nothing: the admin trail has no retention window to prune after."""
    exceptions = database.identity_rule_exceptions_collection
    if exceptions is None:
        return {"ended": 0, "shown": 0, "failed": 0}
    now = now_ms if now_ms is not None else _now_ms()
    ended = shown = failed = 0
    due = await asyncio.wait_for(
        exceptions.find(
            {"archived_at": None, "ended_at": None, "ack": None, "until": {"$ne": None, "$lte": now}}
        ).limit(SWEEP_BATCH).to_list(length=SWEEP_BATCH),
        STORE_TIMEOUT_SECONDS,
    )
    for doc in due:
        try:
            changes = {"ended_at": doc["until"], "updated_at": now, "inbox_pending": True,
                       "pending_token": uuid.uuid4().hex}
            res = await asyncio.wait_for(
                exceptions.update_one(
                    {"_id": doc["_id"], "generation": doc.get("generation"), "ended_at": None, "ack": None},
                    {"$set": changes},
                ),
                STORE_TIMEOUT_SECONDS,
            )
            if getattr(res, "modified_count", 0) == 1:
                ended += 1
        except Exception as exc:  # noqa: BLE001 - this row stays due; the next round tries again
            failed += 1
            logger.warning("identity_rules D1 sweep: one expiry not recorded (%s)", type(exc).__name__)
    pending = await asyncio.wait_for(
        exceptions.find({"archived_at": None, "inbox_pending": True}).limit(SWEEP_BATCH).to_list(length=SWEEP_BATCH),
        STORE_TIMEOUT_SECONDS,
    )
    for doc in pending:
        if await project(doc):
            shown += 1
        else:
            failed += 1
    return {"ended": ended, "shown": shown, "failed": failed}


async def sweep_task() -> None:
    """Leader-only loop (``main._start_leader_background_workers``, ``identity_rules_d1_sweep``)."""
    while True:
        if not database.background_leader:
            logger.info("identity_rules D1 sweep exiting (leadership lost)")
            return
        try:
            await sweep_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("identity_rules D1 sweep failed; retried next round", exc_info=True)
        if not await database.sleep_with_leader_check(SWEEP_SECONDS):
            logger.info("identity_rules D1 sweep exiting during sleep (leadership lost)")
            return
