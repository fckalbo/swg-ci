"""W11 slice 4 round 1: person and group web rules (Mongo ``identity_rules``). Storage and API only.

Nothing here changes a verdict: no resolver reads these rows yet (slice 6). The edge scoped-set provider
(``edge_policy/scoped_set.py``, W11 M6) reads them to send their hosts to the appliance check; it decides
nothing. The everyone layer (allow list, block list, overrides, wildcards, ``timed_exceptions``) is unchanged;
this collection holds the person and group scopes only.

A row: ``_id`` (server-made), ``tenant_id``, ``scope`` (person | group), ``subject`` (the directory
objectGUID, lowercase and dashed), ``target`` {kind host | category, value, subdomains}, ``verdict`` (allow |
block | rbi | monitor), ``status`` (active; draft and inert come from round 3), ``source`` (manual; the other
sources are written by later server code only), ``expires_at`` (null, or at most 90 days ahead),
``reason``, ``given_by``, ``asked_by``, ``created_at`` and ``updated_at``, ``ended_by`` and
``end_reason`` (null until slice 7), and ``rev``.

``rev``: one counter document per tenant (``identity_rules_rev``), bumped in the same Mongo transaction as the row
on every write, so a refused or failed write never moves it. The bump is one atomic update to
``max(rev + 1, now in ms)`` (W11 M6, the CTO's restore ruling (a), :func:`_bump_rev`): a whole-database restore
that puts the counter back is overtaken by the clock, so no rev is issued twice while the clock moves forward; a
clock behind the counter moves it by exactly one. A row keeps the counter value of its own last write; PATCH takes the caller's copy and answers 409 ``rev_mismatch`` when it is stale.
The same transaction writes a receipt to ``identity_rule_writes`` (TTL 1 day), so a write cut off by its timeout
can be told landed or not (the fence, ``_transact``): the trail row then says what happened (CTO ruling Q7).

Writes (POST, PATCH, DELETE): the ``policy_editor`` gate, interactive session only (the three are in
``api_tokens.TOKEN_INTERACTIVE_ONLY_ROUTES``). Each goes through ``admin_audit_chain.guarded_admin_change``:
the trail row first; with the trail down the answer is 503 and nothing changes. Reads: the ``auditor`` gate
(auditor, policy_editor, admin, superadmin); API tokens allowed.

Save checks: a host target must be one the edge can carry (:func:`normalize_rule_host`); at most
:data:`MAX_SCOPED_SUFFIXES` distinct "subdomains included" hosts per tenant (409 ``scoped_suffix_cap``); a
category id must exist (the known ids and the admin-filled ones); an allow or "open safely" behind the security
floor is 422 ``security_floor``, and 503 when the floor cannot be read (``policy/security_floor.py``).
W11 M6: a group rule must name a group the directory index maps to that objectGUID (422 ``group_not_in_directory``;
503 ``directory_unavailable`` with no index loaded). A committed create, update or delete bumps
``swg:policy_generation`` and schedules one edge rebuild (:func:`_edge_follows`).

Reader: :func:`read_rules`, for slice 6 and the wiring. It raises :class:`IdentityRulesUnreadable` on any store
error, and returns a malformed row flagged and counted (``swg_identity_rules_malformed_total{reason}``).
:func:`read_rules_rev` reads the counter the same way (the edge scoped set's ``rev``; a millisecond-sized number
since W11 M6, below 2**53, which the edge reads as u64).

Round 2b, D1 (``more_than_group.py``): a person ``allow`` or ``rbi`` that gives more than the person's groups and the
everyone layer raises one bell item, recorded in ``identity_rule_exceptions`` in the write's own transaction. The
completed trail row of a create or update of such a rule says ``more_than_group`` and ``groups[]``. ``POST
/{rule_id}/acknowledge`` (admin gate, console session only) records who accepted it, once: a second call answers
``already: true`` with no second trail row. An acknowledge writes a receipt and goes through the fence, but does not
move the tenant rev (it changes no verdict).
"""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal, TypeVar

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from prometheus_client import Counter
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt
from pymongo import ReturnDocument, WriteConcern
from pymongo.errors import DuplicateKeyError, PyMongoError

from .. import config, database
from ..admin_audit_chain import TrailedHTTPException, guarded_admin_change
from ..api_tokens import require_interactive_session
from ..auth import Identity
from ..classifier_utils import normalize_hostname_idna
from ..policy.security_floor import FloorUnreadable, category_floor, host_floor
from ..rbac import require_role
from ..util.timezone import iso_utc_to_ms, ms_to_iso_utc, utc_now
from . import more_than_group

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/identity/rules", tags=["identity-rules"])

T = TypeVar("T")

SCOPES = ("person", "group")
VERDICTS = ("allow", "block", "rbi", "monitor")
#: Verdicts that open a site: refused on a target behind the security floor.
OPENING_VERDICTS = frozenset({"allow", "rbi"})
TARGET_KINDS = ("host", "category")
STATUSES = ("active", "draft", "inert")
SOURCES = ("manual", "approval", "import", "team_rules_migration")
#: Group and person scopes: at most 90 days ahead (2160 h, CTO Q-C).
MAX_EXPIRY_HOURS = 90 * 24
MAX_EXPIRY_MS = MAX_EXPIRY_HOURS * 3600 * 1000
#: Same cap as the filter (s5 ``edge_policy/scoped_set.py`` and ``scoped_hosts::MAX_SCOPED_SUFFIXES``).
MAX_SCOPED_SUFFIXES = 10_000
MALFORMED_REASONS = ("bad_scope", "bad_subject", "bad_target", "bad_verdict", "bad_status", "bad_expiry")
READ_TIMEOUT_SECONDS = 5.0
#: The whole transaction, retries included (``with_transaction`` alone retries for up to 120 s).
WRITE_TIMEOUT_SECONDS = 10.0
#: After a timeout, the fence's own insert (CTO ruling Q7: a new session, write concern majority, 2 s).
FENCE_TIMEOUT_SECONDS = 2.0
COMMIT_TIMEOUT_MS = 5_000
LIST_LIMIT_DEFAULT = 50
LIST_LIMIT_MAX = 200
_RULE_ID = re.compile(r"^ir_[0-9a-f]{16}$")

swg_identity_rules_malformed_total = Counter(
    "swg_identity_rules_malformed_total",
    "Stored identity_rules rows the reader returned flagged (never dropped), by reason",
    ["reason"],
)
for _reason in MALFORMED_REASONS:
    swg_identity_rules_malformed_total.labels(reason=_reason)

_STORE_DOWN = {"code": "store_unavailable", "message": "The rule store is unavailable; this change was not made."}
_FLOOR_DOWN = {
    "code": "floor_unreadable",
    "message": "The security checks could not be read; an allow or open-safely rule was not saved.",
}
_NOT_FOUND = {"code": "rule_not_found"}
_DIRECTORY_DOWN = {
    "code": "directory_unavailable",
    "message": "The directory index is not loaded on this appliance, so the group cannot be checked; "
    "this change was not made.",
}
_STORE_TIMEOUT = {
    "code": "store_timeout",
    "message": "The rule store did not answer in time. Reload the rules to see whether the change was saved.",
}
_TIMEOUT_NOT_MADE = {
    "code": "store_unavailable",
    "message": "The rule store did not answer in time; this change was not made.",
}


# --- hosts and subjects -------------------------------------------------------------------------------

_MAX_NAME_LEN = 253
_MAX_LABEL_LEN = 63
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


class InvalidRuleHost(ValueError):
    """A host the edge format cannot carry (s5's ``ScopedSetInvalid`` would refuse the whole scoped set)."""


def normalize_rule_host(host: str) -> str:
    """Lowercase ASCII (punycode) DNS name without trailing dot, or raise :class:`InvalidRuleHost`.

    The edge's rule, copied from s5 ``normalize_scoped_host`` (``edge_policy/scoped_set.py:83-97`` at
    4aa445dc9): ``classifier_utils.normalize_hostname_idna``, then labels of 1 to 63 of ``a-z 0-9 -`` and 253
    characters at most; a single label is a valid name. ``tests/fixtures/identity_rule_hosts.json`` is the
    shared corpus: the wiring branch runs it against both functions, so they cannot drift.
    """
    raw = str(host or "")
    name = normalize_hostname_idna(raw).strip().rstrip(".").lower()
    if not name or len(name) > _MAX_NAME_LEN or not name.isascii():
        raise InvalidRuleHost(f"host not representable at the edge: {raw[:80]!r}")
    for label in name.split("."):
        if not label or len(label) > _MAX_LABEL_LEN or not set(label) <= _LABEL_CHARS:
            raise InvalidRuleHost(f"host not representable at the edge: {raw[:80]!r}")
    return name


_GUID_BODY = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_GUID = re.compile(rf"^(?:\{{({_GUID_BODY})\}}|({_GUID_BODY}))$")
_NIL_GUID = "00000000-0000-0000-0000-000000000000"


class InvalidSubject(ValueError):
    """Not a directory objectGUID."""


def canonical_guid(value: Any) -> str:
    """The objectGUID in the directory store's form (lowercase, dashed: ``ldap_browse.format_object_guid``).

    Accepts the dashed form, any case, optionally in braces. The nil GUID is refused.
    """
    if not isinstance(value, str):
        raise InvalidSubject("subject must be a GUID")
    m = _GUID.match(value.strip())
    if not m:
        raise InvalidSubject("subject must be a GUID")
    out = str(uuid.UUID(m.group(1) or m.group(2)))
    if out == _NIL_GUID:
        raise InvalidSubject("subject must be a GUID")
    return out


# --- the reader ---------------------------------------------------------------------------------------


class IdentityRulesUnreadable(Exception):
    """The rule store could not be read. Never read as "no rules"."""


@dataclass(frozen=True)
class IdentityRule:
    """One stored rule as read. ``malformed`` names what is wrong with the row (empty when nothing is).

    ``host`` is the normalised host whenever one can be read from the row, whatever else is wrong with it (the
    wiring scopes it). ``target_kind`` and ``target_value`` are None when the target cannot be read.
    """

    rule_id: str
    tenant_id: str
    scope: str | None
    subject: str | None
    target_kind: str | None
    target_value: str | None
    subdomains: bool
    verdict: str | None
    status: str | None
    source: str | None
    expires_at: int | None
    rev: int | None
    host: str | None
    malformed: frozenset[str] = frozenset()

    def active_at(self, now_ms: int) -> bool:
        """Status active, not past its end, and nothing malformed (an expiry that cannot be read stops it)."""
        if self.malformed or self.status != "active":
            return False
        return self.expires_at is None or self.expires_at > now_ms


def _plain_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def parse_rule(doc: dict[str, Any]) -> IdentityRule:
    """Read one stored row. Never raises: what cannot be read is None and named in ``malformed``."""
    bad: set[str] = set()
    scope = doc.get("scope")
    if scope not in SCOPES:
        bad.add("bad_scope")
        scope = None
    raw_subject = doc.get("subject")
    try:
        subject: str | None = canonical_guid(raw_subject)
        if subject != raw_subject:
            bad.add("bad_subject")
    except InvalidSubject:
        bad.add("bad_subject")
        subject = None

    kind: str | None = None
    value: str | None = None
    host: str | None = None
    subdomains = False
    target = doc.get("target")
    if not isinstance(target, dict):
        bad.add("bad_target")
    else:
        raw_kind, raw_value, raw_sub = target.get("kind"), target.get("value"), target.get("subdomains")
        readable_host: str | None = None
        if isinstance(raw_value, str):
            try:
                readable_host = normalize_rule_host(raw_value)
            except InvalidRuleHost:
                readable_host = None
        if raw_kind == "host":
            if readable_host is None:
                bad.add("bad_target")
            else:
                kind, value, host = "host", readable_host, readable_host
                if readable_host != raw_value:
                    bad.add("bad_target")
            if isinstance(raw_sub, bool):
                subdomains = raw_sub
            else:
                # When in doubt the wider scope: more names go to the appliance check, never fewer.
                bad.add("bad_target")
                subdomains = True
        elif raw_kind == "category":
            cid = raw_value.strip().lower() if isinstance(raw_value, str) else ""
            if not cid:
                bad.add("bad_target")
            else:
                kind, value = "category", cid
                if cid != raw_value:
                    bad.add("bad_target")
            if raw_sub is not False:
                bad.add("bad_target")
        else:
            bad.add("bad_target")
            # The kind cannot be read: keep a readable host anyway (the wiring scopes it; harmless if it is not).
            host = readable_host
            subdomains = raw_sub if isinstance(raw_sub, bool) else True

    verdict = doc.get("verdict")
    if verdict not in VERDICTS:
        bad.add("bad_verdict")
        verdict = None
    status = doc.get("status")
    if status not in STATUSES:
        bad.add("bad_status")
        status = None
    raw_expiry = doc.get("expires_at")
    expires_at = _plain_int(raw_expiry)
    if raw_expiry is not None and (expires_at is None or expires_at < 0):
        bad.add("bad_expiry")
        expires_at = None
    source = doc.get("source") if doc.get("source") in SOURCES else None
    return IdentityRule(
        rule_id=str(doc.get("_id")),
        tenant_id=str(doc.get("tenant_id") or ""),
        scope=scope,
        subject=subject,
        target_kind=kind,
        target_value=value,
        subdomains=subdomains,
        verdict=verdict,
        status=status,
        source=source,
        expires_at=expires_at,
        rev=_plain_int(doc.get("rev")),
        host=host,
        malformed=frozenset(bad),
    )


async def read_rules(tenant_id: str) -> list[IdentityRule]:
    """Every rule of the tenant. Raises :class:`IdentityRulesUnreadable` on any store error, never "no rules".

    A malformed row comes back flagged (``IdentityRule.malformed``) and is counted once per reason.
    """
    tid = (tenant_id or "global").strip() or "global"
    coll = database.identity_rules_collection
    if coll is None:
        raise IdentityRulesUnreadable("identity_rules store not connected")
    try:
        docs = await asyncio.wait_for(coll.find({"tenant_id": tid}).to_list(length=None), READ_TIMEOUT_SECONDS)
    except Exception as exc:  # noqa: BLE001 - any store error, timeout included: unreadable, never empty
        raise IdentityRulesUnreadable(f"identity_rules read failed: {type(exc).__name__}") from exc
    rules = [parse_rule(doc) for doc in docs]
    flagged = 0
    for rule in rules:
        for reason in rule.malformed:
            swg_identity_rules_malformed_total.labels(reason=reason).inc()
        flagged += bool(rule.malformed)
    if flagged:
        logger.warning("identity_rules: %d malformed row(s) for tenant %s returned flagged", flagged, tid)
    return rules


async def read_rules_rev(tenant_id: str) -> int:
    """The tenant's rule counter (``identity_rules_rev``; 0 before the first write).

    W11 M6: the edge scoped set's ``rev``. Raises :class:`IdentityRulesUnreadable` on any store error or a stored
    value that is not a counter, never 0.
    """
    tid = (tenant_id or "global").strip() or "global"
    revs = database.identity_rules_rev_collection
    if revs is None:
        raise IdentityRulesUnreadable("identity_rules_rev store not connected")
    try:
        doc = await asyncio.wait_for(revs.find_one({"_id": tid}), READ_TIMEOUT_SECONDS)
    except Exception as exc:  # noqa: BLE001 - any store error, timeout included: unreadable, never 0
        raise IdentityRulesUnreadable(f"identity_rules_rev read failed: {type(exc).__name__}") from exc
    if doc is None:
        return 0
    rev = _plain_int(doc.get("rev"))
    if rev is None or rev < 0:
        raise IdentityRulesUnreadable("identity_rules_rev holds no counter")
    return rev


# --- request bodies -----------------------------------------------------------------------------------


class TargetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["host", "category"]
    value: str = Field(..., min_length=1, max_length=512)
    subdomains: StrictBool = False


class RuleCreateBody(BaseModel):
    """``status`` and ``source`` are server fields: a body naming them (or any other field) is refused (422)."""

    model_config = ConfigDict(extra="forbid")

    scope: Literal["person", "group"]
    subject: str = Field(..., min_length=1, max_length=64)
    target: TargetIn
    verdict: Literal["allow", "block", "rbi", "monitor"]
    #: ISO-8601 with Z or an offset, or null; checked by ``_expiry_in`` (422 invalid_time), not by the model.
    expires_at: Any = None
    reason: str = Field(default="", max_length=500)
    asked_by: str | None = Field(default=None, max_length=256)


class RulePatchBody(BaseModel):
    """The caller's ``rev`` and the fields to change. Scope and subject do not change (a new rule)."""

    model_config = ConfigDict(extra="forbid")

    rev: StrictInt = Field(..., ge=1)
    target: TargetIn | None = None
    verdict: Literal["allow", "block", "rbi", "monitor"] | None = None
    expires_at: Any = None
    reason: str | None = Field(default=None, max_length=500)


class RuleDeleteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="", max_length=500)


# --- checks -------------------------------------------------------------------------------------------


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _now_ms() -> int:
    return int(time.time() * 1000)


def _rev_clock_ms() -> int:
    """The rev floor's clock (W11 M6): the wall clock in ms. The one seam a test sets (``identity_rules_env``)."""
    return int(time.time() * 1000)


def _subject(value: str) -> str:
    try:
        return canonical_guid(value)
    except InvalidSubject:
        raise HTTPException(
            status_code=422, detail={"code": "invalid_subject", "message": "subject must be a directory objectGUID"}
        ) from None


def _target(body: TargetIn) -> dict[str, Any]:
    if body.kind == "host":
        try:
            host = normalize_rule_host(body.value)
        except InvalidRuleHost:
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "invalid_target",
                    "reason": "host",
                    "message": (
                        "Not a host name the gateway can carry (labels of a-z, 0-9 and -, 253 characters at most)."
                    ),
                },
            ) from None
        return {"kind": "host", "value": host, "subdomains": bool(body.subdomains)}
    cid = body.value.strip().lower()
    if not cid or len(cid) > 128:
        raise HTTPException(status_code=422, detail={"code": "invalid_target", "reason": "category"})
    if body.subdomains:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_target", "reason": "subdomains", "message": "subdomains is for host targets only"},
        )
    return {"kind": "category", "value": cid, "subdomains": False}


_INVALID_TIME = {
    "code": "invalid_time",
    "message": "expires_at must be an ISO-8601 time with Z or an offset (for example 2027-01-31T17:00:00Z), or null.",
}


def _expiry_in(value: Any) -> int | None:
    """``expires_at`` from a body, as stored ms: null (no end), or ISO-8601 with ``Z`` or an explicit offset.

    A naive time, any other string, or a number (a client still sending ms) is 422 ``invalid_time``. Digits past
    the millisecond are truncated (``util/timezone.iso_utc_to_ms``).
    """
    if value is None:
        return None
    if isinstance(value, str):
        try:
            return iso_utc_to_ms(value)
        except ValueError:
            pass
    raise HTTPException(status_code=422, detail=_INVALID_TIME)


def _time_out(value: Any) -> str | None:
    """A stored ms time as the API's ``YYYY-MM-DDTHH:MM:SS.mmmZ``; null when absent or not readable as ms."""
    ms = _plain_int(value)
    if ms is None:
        return None
    try:
        return ms_to_iso_utc(ms)
    except ValueError:
        return None


_TIME_FIELDS = frozenset({"expires_at", "created_at", "updated_at"})


def _check_expiry(expires_at: int | None, now_ms: int) -> None:
    if expires_at is None:
        return
    if expires_at <= now_ms:
        raise HTTPException(
            status_code=422, detail={"code": "invalid_expiry", "reason": "past", "message": "The end time has passed."}
        )
    if expires_at > now_ms + MAX_EXPIRY_MS:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "invalid_expiry",
                "reason": "too_far",
                "max_hours": MAX_EXPIRY_HOURS,
                "message": "A person or group rule ends at most 90 days ahead.",
            },
        )


def _check_group_maps(tenant: str, subject: str) -> None:
    """A group rule names a group the directory index maps to that objectGUID (RULINGS (CTO) W11 M6), so a group
    block can always be matched. An unknown or deleted group is 422 ``group_not_in_directory``, never stored; with no
    index loaded on this worker the group cannot be checked: 503."""
    from . import member_index

    found = member_index.lookup_group(tenant, subject)
    if found.generation is None:
        raise HTTPException(status_code=503, detail=_DIRECTORY_DOWN)
    if found.found:
        try:
            if canonical_guid(found.object_guid) == subject:
                return
        except InvalidSubject:
            pass
        reason = "no_object_guid"
    else:
        reason = "deleted" if found.deleted_in_ad_at else "unknown"
    raise HTTPException(
        status_code=422,
        detail={
            "code": "group_not_in_directory",
            "reason": reason,
            "message": "A group rule must name a directory group by its objectGUID; the directory index does not "
            "have this one.",
        },
    )


async def _check_category_exists(tenant: str, cid: str) -> None:
    """The known ids (``categories/service.py`` KNOWN_CATEGORIES) or an admin-filled one (CTO Q-6)."""
    from ..categories import service as category_service

    if cid in category_service.KNOWN_CATEGORIES:
        return
    try:
        filled = await category_service.admin_category_ids(tenant)
    except Exception as exc:  # noqa: BLE001 - the id cannot be verified: refuse
        logger.warning("identity_rules: category store unreadable (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=503,
            detail={"code": "category_store_unavailable", "message": "The category list could not be read."},
        ) from exc
    if cid not in filled:
        raise HTTPException(status_code=422, detail={"code": "unknown_category", "category": cid})


async def _check_floor(tenant: str, target: dict[str, Any], verdict: str) -> None:
    """D3: an allow or open-safely behind the floor is 422; a floor that cannot be read is 503."""
    if verdict not in OPENING_VERDICTS:
        return
    if target["kind"] == "category":
        hit = category_floor(target["value"])
    else:
        try:
            hit = await host_floor(tenant, target["value"])
        except FloorUnreadable as exc:
            logger.warning("identity_rules: security floor unreadable (%s); allow refused", exc)
            raise HTTPException(status_code=503, detail=_FLOOR_DOWN) from exc
    if hit is not None:
        raise HTTPException(status_code=422, detail=hit.refusal())


# --- the store ----------------------------------------------------------------------------------------


def _store() -> tuple[Any, Any]:
    coll, revs = database.identity_rules_collection, database.identity_rules_rev_collection
    if coll is None or revs is None or database.identity_rule_writes_collection is None:
        raise HTTPException(status_code=503, detail=_STORE_DOWN)
    return coll, revs


def _exceptions() -> Any:
    """The D1 exception store (round 2b). Every write needs it: a write that cannot record its D1 state is refused."""
    exceptions = database.identity_rule_exceptions_collection
    if exceptions is None:
        raise HTTPException(status_code=503, detail=_STORE_DOWN)
    return exceptions


class _Fenced(Exception):
    """This write's receipt id is already taken (by the fence's marker): the transaction cannot commit."""


async def _transact(
    coll: Any,
    revs: Any,
    work: Callable[[Any, int | None], Awaitable[T]],
    *,
    tenant: str,
    rule_id: str,
    op: str,
    bump_rev: bool = True,
) -> T:
    """One Mongo transaction: the rev bump, the write's receipt and the row change commit together or not at all.

    The receipt ``{_id: write_id, tenant_id, rule_id, rev, op, created_at}`` goes to ``identity_rule_writes`` in
    the same transaction. A committed write with a rev bump then reaches the edge (:func:`_edge_follows`). When the
    transaction runs past ``WRITE_TIMEOUT_SECONDS`` the fence (:func:`_fence`)
    says whether it landed: landed is the normal answer (what the write built, no second read); not landed is
    503 with the failed row's outcome ``not_found_at_check``; a fence that cannot answer is 503 ``store_timeout``
    with outcome ``unknown`` (CTO ruling Q7).

    ``bump_rev=False`` (round 2b, the D1 acknowledge, lead Q6): the receipt and the fence as for every write, but
    the tenant rev does not move (``rev`` is None in the receipt and for ``work``): the change opens or closes
    nothing, and the rev feeds the scoped set and the edge cache key.
    """
    writes = database.identity_rule_writes_collection
    client = getattr(getattr(coll, "database", None), "client", None)
    if client is None or writes is None:
        raise HTTPException(status_code=503, detail=_STORE_DOWN)
    write_id = str(uuid.uuid4())
    built: list[T] = []  # what the last completed attempt built; the committed one, when one commits

    async def attempt(session: Any) -> T:
        rev = await _bump_rev(revs, tenant, session) if bump_rev else None
        receipt = {"_id": write_id, "tenant_id": tenant, "rule_id": rule_id, "rev": rev, "op": op}
        try:
            await writes.insert_one({**receipt, "created_at": utc_now()}, session=session)
        except DuplicateKeyError as exc:
            raise _Fenced(write_id) from exc
        result = await work(session, rev)
        built[:] = [result]
        return result

    async def run() -> T:
        async with await client.start_session() as session:
            return await session.with_transaction(attempt, max_commit_time_ms=COMMIT_TIMEOUT_MS)

    try:
        result = await asyncio.wait_for(run(), WRITE_TIMEOUT_SECONDS)
    except asyncio.TimeoutError as exc:
        outcome, check_error = await _fence(writes, write_id)
        logger.warning(
            "identity_rules: %s timed out after %.0f s; fence says %s", op, WRITE_TIMEOUT_SECONDS, outcome
        )
        if outcome == "landed" and built:
            if bump_rev:
                await _edge_follows(tenant)
            return built[0]
        if outcome == "not_landed":
            raise TrailedHTTPException(
                status_code=503,
                detail=_TIMEOUT_NOT_MADE,
                trail_failure={"outcome": "not_found_at_check", "error": type(exc).__name__},
            ) from exc
        if bump_rev:
            await _edge_follows(tenant)  # it may have landed: a rebuild reads what is there either way
        raise TrailedHTTPException(
            status_code=503,
            detail=_STORE_TIMEOUT,
            # "landed" with nothing built cannot happen (a commit follows a completed attempt); if it ever did,
            # the change landed but its answer is lost: unknown, not failed.
            trail_failure={"outcome": "unknown", "error": check_error or "ResultNotRecorded"},
        ) from exc
    except _Fenced as exc:
        logger.warning("identity_rules: %s receipt id already fenced; nothing written", op)
        raise HTTPException(status_code=503, detail=_STORE_DOWN) from exc
    except DuplicateKeyError as exc:
        raise HTTPException(
            status_code=409,
            detail={"code": "duplicate_rule", "message": "This person or group already has a rule for this target."},
        ) from exc
    except PyMongoError as exc:
        logger.warning("identity_rules: write failed (%s); nothing written", type(exc).__name__)
        raise HTTPException(status_code=503, detail=_STORE_DOWN) from exc
    if bump_rev:
        await _edge_follows(tenant)
    return result


async def _edge_follows(tenant: str) -> None:
    """W11 M6 (RULINGS (CTO) W11 M6 (1)): a committed rule write reaches the edge without waiting for the periodic
    build. As the list writers do (``admin.py``): bump the tenant's change number (``swg:policy_generation``, which a
    rebuild covers) and schedule one debounced rebuild; the request does not wait for it. A failure here never fails
    the committed write: it is logged and the periodic build still covers the change."""
    try:
        from ..policy.cache_invalidation import invalidate_domain_cache_pattern

        await invalidate_domain_cache_pattern(tenant, "")
        if config.EDGE_POLICY_ENABLED:
            from ..edge_policy.hooks import schedule_edge_policy_rebuild

            schedule_edge_policy_rebuild(tenant)
    except Exception:  # noqa: BLE001 - the write is committed; the periodic build covers it
        logger.warning("identity_rules: edge rebuild not scheduled tenant=%s", tenant, exc_info=True)


async def _fence(writes: Any, write_id: str) -> tuple[str, str | None]:
    """After a timeout: did the write with ``write_id`` land? ``("landed" | "not_landed" | "unknown", error)``.

    Insert ``{_id: write_id, abandoned: true, created_at}`` outside any transaction, in a new session, with
    write concern majority, bounded to ``FENCE_TIMEOUT_SECONDS``. A duplicate key means the transaction's
    receipt committed: landed. An insert that succeeds takes the id, so that transaction can never commit (its
    own receipt insert would conflict): not landed, for certain. Any error or the bound: unknown.
    """

    async def mark() -> None:
        client = writes.database.client
        concern = WriteConcern(w="majority", wtimeout=int(FENCE_TIMEOUT_SECONDS * 1000))
        majority = writes.with_options(write_concern=concern)
        async with await client.start_session() as session:
            await majority.insert_one({"_id": write_id, "abandoned": True, "created_at": utc_now()}, session=session)

    try:
        await asyncio.wait_for(mark(), FENCE_TIMEOUT_SECONDS)
    except DuplicateKeyError:
        return "landed", None
    except Exception as exc:  # noqa: BLE001 - the fence cannot answer: unknown, never a guess
        return "unknown", type(exc).__name__
    return "not_landed", None


async def _bump_rev(revs: Any, tenant: str, session: Any) -> int:
    """Move the tenant rev in the write's transaction: one atomic pipeline update, ``max(rev + 1, now in ms)``.

    W11 M6, the CTO's restore ruling (a). The edge drops its L2 verdicts only when ``scoped_rev`` changes, so a rev
    must never repeat: a whole-database restore brings an older counter back, and the clock floor moves the next
    write past every rev issued before it. A clock behind the counter (set back, or slower than the writes) still
    moves it by exactly one: never down, never a repeat; it then degrades to the old +1. A missing document is
    made at the clock. A ms clock stays below 2**53.
    """
    floor = int(_rev_clock_ms())
    doc = await revs.find_one_and_update(
        {"_id": tenant},
        [{"$set": {"rev": {"$max": [{"$add": [{"$ifNull": ["$rev", 0]}, 1]}, floor]}}}],
        upsert=True,
        return_document=ReturnDocument.AFTER,
        session=session,
    )
    return int(doc["rev"])


async def _check_suffix_cap(
    coll: Any, tenant: str, target: dict[str, Any], *, session: Any, exclude: str | None = None
) -> None:
    """At most MAX_SCOPED_SUFFIXES distinct subdomains hosts per tenant; a suffix already held adds nothing."""
    if target["kind"] != "host" or not target["subdomains"]:
        return
    base: dict[str, Any] = {"tenant_id": tenant, "target.kind": "host", "target.subdomains": True}
    if exclude is not None:
        base["_id"] = {"$ne": exclude}
    if await coll.find_one({**base, "target.value": target["value"]}, session=session) is not None:
        return
    if len(await coll.distinct("target.value", base, session=session)) >= MAX_SCOPED_SUFFIXES:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "scoped_suffix_cap",
                "max": MAX_SCOPED_SUFFIXES,
                "message": "The gateway carries at most 10,000 'subdomains included' sites for person and group rules.",
            },
        )


async def _load_one(coll: Any, tenant: str, rule_id: str) -> dict[str, Any]:
    try:
        doc = await asyncio.wait_for(coll.find_one({"_id": rule_id, "tenant_id": tenant}), READ_TIMEOUT_SECONDS)
    except (PyMongoError, asyncio.TimeoutError) as exc:
        raise HTTPException(status_code=503, detail=_STORE_DOWN) from exc
    if doc is None:
        raise HTTPException(status_code=404, detail=_NOT_FOUND)
    return doc


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return str(value)


_ROW_FIELDS = (
    "scope", "subject", "target", "verdict", "status", "source", "expires_at", "reason", "given_by",
    "asked_by", "created_at", "updated_at", "ended_by", "end_reason", "rev",
)  # fmt: skip


def _serialize(doc: dict[str, Any], rule: IdentityRule) -> dict[str, Any]:
    out: dict[str, Any] = {"id": str(doc.get("_id"))}
    out.update({f: _plain(doc.get(f)) for f in _ROW_FIELDS if f not in _TIME_FIELDS})
    # API times are ISO-8601 UTC; storage keeps ms. An expiry the reader cannot read is null here and the row
    # carries ``malformed: ["bad_expiry"]`` (it is not active).
    out["expires_at"] = _time_out(rule.expires_at)
    out["created_at"] = _time_out(doc.get("created_at"))
    out["updated_at"] = _time_out(doc.get("updated_at"))
    out["ack"] = more_than_group.ack_out(doc.get("ack"))  # round 2b: who accepted a D1 item, once raised
    if rule.malformed:
        out["malformed"] = sorted(rule.malformed)
    return out


#: A row whose floor could not be checked (sources unreadable, or the target itself cannot be read). Never
#: null: the console must not draw such a row as clear. Shape proposed in the round-1 report.
FLOOR_UNCHECKED: dict[str, Any] = {"checked": False}


async def _rows_with_floor(tenant: str, docs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Serialise rows; each allow or rbi row gets ``floor``: null | {reason, ...} | FLOOR_UNCHECKED."""
    rows: list[dict[str, Any]] = []
    checked = True
    sources_down = False  # after the first unreadable source, the other hosts are not tried
    seen: dict[str, dict[str, Any] | None] = {}
    for doc in docs:
        rule = parse_rule(doc)
        row = _serialize(doc, rule)
        if rule.verdict in OPENING_VERDICTS:
            floor: dict[str, Any] | None = None
            known = False
            if rule.target_kind == "category" and rule.target_value:
                hit = category_floor(rule.target_value)
                floor, known = (hit.body() if hit else None), True
            elif rule.target_kind == "host" and rule.target_value and not sources_down:
                if rule.target_value in seen:
                    floor, known = seen[rule.target_value], True
                else:
                    try:
                        hit = await host_floor(tenant, rule.target_value)
                        floor, known = (hit.body() if hit else None), True
                        seen[rule.target_value] = floor
                    except FloorUnreadable as exc:
                        logger.warning("identity_rules list: security floor unreadable (%s)", exc)
                        sources_down = True
            if not known:
                checked = False
                floor = dict(FLOOR_UNCHECKED)
            row["floor"] = floor
        rows.append(row)
    return rows, checked


def _trail_value(field: str, value: Any) -> Any:
    """A value as the trail shows it: times in the API's ISO form, the rest as plain JSON."""
    return _time_out(value) if field in _TIME_FIELDS else _plain(value)


def _started(
    rule_id: str, *, scope: Any, subject: Any, target: Any, verdict: Any, expires_at: Any, reason: Any
) -> dict[str, Any]:
    """Trail details: what the rule is. No person name, no token, no secret (the subject is a GUID)."""
    return {
        "rule_id": rule_id,
        "scope": _plain(scope),
        "subject": _plain(subject),
        "target": _plain(target),
        "verdict": _plain(verdict),
        "expires_at": _time_out(expires_at),
        "reason": _plain(reason),
    }


async def _d1_covered(coll: Any, tenant: str, row: dict[str, Any], pre: Any, now_ms: int, session: Any) -> bool:
    """Round 2b D1: the everyone layer (read before the trail row) or an active group rule of one of the person's
    groups, read here in the write's own transaction (a store error is the write's 503, nothing written)."""
    if pre.everyone_covers:
        return True
    if not pre.groups.readable or not pre.groups.allow_groups:
        return False
    target = row["target"]
    docs = await coll.find(
        {"tenant_id": tenant, "scope": "group", "target.kind": target["kind"], "target.value": target["value"]},
        session=session,
    ).to_list(length=None)
    return more_than_group.group_covers(
        [parse_rule(d) for d in docs],
        target=target,
        verdict=row["verdict"],
        until=row.get("expires_at"),
        allow_groups=pre.groups.allow_groups,
        now_ms=now_ms,
    )


def _actor(principal: Identity) -> tuple[str, str]:
    return str(principal.user_id or ""), more_than_group.display_name(principal)


# --- routes -------------------------------------------------------------------------------------------


@router.post("", status_code=201)
async def create_identity_rule(
    body: RuleCreateBody,
    request: Request,
    principal: Identity = Depends(require_role("policy_editor")),
) -> dict[str, Any]:
    tenant = _tenant(principal)
    coll, revs = _store()
    exceptions = _exceptions()
    subject = _subject(body.subject)
    if body.scope == "group":
        _check_group_maps(tenant, subject)
    target = _target(body.target)
    now = _now_ms()
    expires_ms = _expiry_in(body.expires_at)
    _check_expiry(expires_ms, now)
    await _check_floor(tenant, target, body.verdict)  # a category's floor needs no store: before the id check
    if target["kind"] == "category":
        await _check_category_exists(tenant, target["value"])
    rule_id = "ir_" + secrets.token_hex(8)
    doc: dict[str, Any] = {
        "_id": rule_id,
        "tenant_id": tenant,
        "scope": body.scope,
        "subject": subject,
        "target": target,
        "verdict": body.verdict,
        "status": "active",
        "source": "manual",
        "expires_at": expires_ms,
        "reason": body.reason,
        "given_by": str(principal.user_id or ""),
        "asked_by": body.asked_by,
        "created_at": now,
        "updated_at": now,
        "ended_by": None,
        "end_reason": None,
    }
    d1 = more_than_group.applies(body.scope, body.verdict)
    pre = await more_than_group.read_before(tenant, subject=subject, target=target, verdict=body.verdict) if d1 else None

    async def perform() -> tuple[dict[str, Any], more_than_group.Outcome]:
        async def work(session: Any, rev: int | None) -> tuple[dict[str, Any], more_than_group.Outcome]:
            await _check_suffix_cap(coll, tenant, target, session=session)
            row = {**doc, "rev": rev}
            covered = await _d1_covered(coll, tenant, row, pre, now, session) if d1 else False
            outcome = await more_than_group.record(
                exceptions, session, tenant=tenant, rule_id=rule_id, rule=row, pre=pre, covered=covered,
                now_ms=now, actor=_actor(principal),
            )
            await coll.insert_one(row, session=session)
            return row, outcome

        row, outcome = await _transact(coll, revs, work, tenant=tenant, rule_id=rule_id, op="create")
        await outcome.publish()  # after the commit; never raises (pending is kept for the sweep)
        return row, outcome

    row, _outcome = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="identity_rule.create",
        started_details=_started(
            rule_id,
            scope=body.scope,
            subject=subject,
            target=target,
            verdict=body.verdict,
            expires_at=expires_ms,
            reason=body.reason,
        ),
        perform=perform,
        completed_details=lambda r: {"rev": r[0]["rev"], **r[1].trail()},
    )
    rows, checked = await _rows_with_floor(tenant, [row])
    return {"rule": rows[0], "floor_checked": checked}


@router.get("")
async def list_identity_rules(
    scope: Literal["person", "group"] | None = Query(default=None),
    subject: str | None = Query(default=None, max_length=64),
    target: str | None = Query(default=None, max_length=512),
    cursor: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=LIST_LIMIT_DEFAULT, ge=1, le=LIST_LIMIT_MAX),
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    tenant = _tenant(principal)
    coll, _revs = _store()
    query: dict[str, Any] = {"tenant_id": tenant}
    if scope is not None:
        query["scope"] = scope
    if subject is not None:
        query["subject"] = _subject(subject)
    if target is not None:
        try:
            query["target.value"] = normalize_rule_host(target)
        except InvalidRuleHost:
            query["target.value"] = target.strip().lower()
    if cursor is not None:
        if not _RULE_ID.match(cursor):
            raise HTTPException(status_code=422, detail={"code": "invalid_cursor"})
        query["_id"] = {"$gt": cursor}
    try:
        docs = await asyncio.wait_for(
            coll.find(query).sort("_id", 1).limit(limit + 1).to_list(length=limit + 1), READ_TIMEOUT_SECONDS
        )
    except (PyMongoError, asyncio.TimeoutError) as exc:
        raise HTTPException(status_code=503, detail=_STORE_DOWN) from exc
    more = len(docs) > limit
    docs = docs[:limit]
    rows, checked = await _rows_with_floor(tenant, docs)
    return {"rules": rows, "next_cursor": str(docs[-1]["_id"]) if more else None, "floor_checked": checked}


@router.get("/{rule_id}")
async def get_identity_rule(rule_id: str, principal: Identity = Depends(require_role("auditor"))) -> dict[str, Any]:
    tenant = _tenant(principal)
    coll, _revs = _store()
    doc = await _load_one(coll, tenant, rule_id)
    rows, checked = await _rows_with_floor(tenant, [doc])
    return {"rule": rows[0], "floor_checked": checked}


@router.patch("/{rule_id}")
async def update_identity_rule(
    rule_id: str,
    body: RulePatchBody,
    request: Request,
    principal: Identity = Depends(require_role("policy_editor")),
) -> dict[str, Any]:
    tenant = _tenant(principal)
    coll, revs = _store()
    exceptions = _exceptions()
    current = await _load_one(coll, tenant, rule_id)
    if current.get("rev") != body.rev:
        raise HTTPException(status_code=409, detail={"code": "rev_mismatch", "rev": _plain(current.get("rev"))})
    rule = parse_rule(current)
    if rule.malformed:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "malformed_rule",
                "malformed": sorted(rule.malformed),
                "message": "This rule cannot be read whole; delete it instead.",
            },
        )
    if rule.scope == "group":
        _check_group_maps(tenant, rule.subject)
    sent = body.model_fields_set
    new: dict[str, Any] = {}
    if "target" in sent:
        if body.target is None:
            raise HTTPException(status_code=422, detail={"code": "invalid_target", "reason": "missing"})
        new["target"] = _target(body.target)
    if "verdict" in sent:
        if body.verdict is None:
            raise HTTPException(status_code=422, detail={"code": "invalid_verdict"})
        new["verdict"] = body.verdict
    now = _now_ms()
    if "expires_at" in sent:
        expires_ms = _expiry_in(body.expires_at)
        _check_expiry(expires_ms, now)
        new["expires_at"] = expires_ms
    if "reason" in sent:
        new["reason"] = body.reason or ""
    changed = {
        k: {"from": _trail_value(k, current.get(k)), "to": _trail_value(k, v)}
        for k, v in new.items()
        if current.get(k) != v
    }
    target = new.get("target", current["target"])
    verdict = new.get("verdict", current["verdict"])
    if not changed:
        rows, checked = await _rows_with_floor(tenant, [current])
        return {"rule": rows[0], "floor_checked": checked, "changed": []}
    # Every update that leaves an allow or open-safely is checked, as a create is (D3).
    await _check_floor(tenant, target, verdict)
    if "target" in changed and target["kind"] == "category":
        await _check_category_exists(tenant, target["value"])
    updates = {k: new[k] for k in changed}
    after = {**current, **updates, "updated_at": now}
    d1 = more_than_group.applies(after.get("scope"), after.get("verdict"), after.get("status"))
    pre = (
        await more_than_group.read_before(tenant, subject=after["subject"], target=after["target"], verdict=after["verdict"])
        if d1
        else None
    )

    async def perform() -> tuple[dict[str, Any], more_than_group.Outcome]:
        async def work(session: Any, rev: int | None) -> tuple[dict[str, Any], more_than_group.Outcome]:
            if "target" in updates:
                await _check_suffix_cap(coll, tenant, updates["target"], session=session, exclude=rule_id)
            covered = await _d1_covered(coll, tenant, after, pre, now, session) if d1 else False
            outcome = await more_than_group.record(
                exceptions, session, tenant=tenant, rule_id=rule_id, rule={**after, "rev": rev}, pre=pre,
                covered=covered, now_ms=now, actor=_actor(principal),
            )
            fields = {**updates, "updated_at": now, "rev": rev}
            if outcome.reset_rule_ack:
                fields["ack"] = None  # a new exception: the old acknowledgement does not cover it
            updated = await coll.find_one_and_update(
                {"_id": rule_id, "tenant_id": tenant, "rev": body.rev},
                {"$set": fields},
                return_document=ReturnDocument.AFTER,
                session=session,
            )
            if updated is None:  # changed or deleted since it was read: the transaction aborts, rev unchanged
                still = await coll.find_one({"_id": rule_id, "tenant_id": tenant}, session=session)
                if still is None:
                    raise HTTPException(status_code=404, detail=_NOT_FOUND)
                raise HTTPException(status_code=409, detail={"code": "rev_mismatch", "rev": _plain(still.get("rev"))})
            return updated, outcome

        row, outcome = await _transact(coll, revs, work, tenant=tenant, rule_id=rule_id, op="update")
        await outcome.publish()
        return row, outcome

    row, _outcome = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="identity_rule.update",
        started_details={
            **_started(
                rule_id,
                scope=current.get("scope"),
                subject=current.get("subject"),
                target=target,
                verdict=verdict,
                expires_at=new.get("expires_at", current.get("expires_at")),
                reason=new.get("reason", current.get("reason")),
            ),
            "changed": changed,
        },
        perform=perform,
        completed_details=lambda r: {"rev": r[0]["rev"], **r[1].trail()},
    )
    rows, checked = await _rows_with_floor(tenant, [row])
    return {"rule": rows[0], "floor_checked": checked, "changed": sorted(changed)}


@router.delete("/{rule_id}")
async def delete_identity_rule(
    rule_id: str,
    request: Request,
    body: RuleDeleteBody | None = Body(default=None),
    principal: Identity = Depends(require_role("policy_editor")),
) -> dict[str, Any]:
    tenant = _tenant(principal)
    coll, revs = _store()
    exceptions = _exceptions()
    current = await _load_one(coll, tenant, rule_id)
    reason = body.reason if body is not None else ""
    now = _now_ms()

    async def perform() -> dict[str, Any]:
        async def work(session: Any, rev: int | None) -> tuple[dict[str, Any], more_than_group.Outcome]:
            result = await coll.delete_one({"_id": rule_id, "tenant_id": tenant}, session=session)
            if getattr(result, "deleted_count", 0) != 1:  # deleted since it was read: abort, rev unchanged
                raise HTTPException(status_code=404, detail=_NOT_FOUND)
            outcome = await more_than_group.record(  # D1: an unacknowledged item ends with its rule
                exceptions, session, tenant=tenant, rule_id=rule_id, rule=None, pre=None, covered=False,
                now_ms=now, actor=_actor(principal),
            )
            return {"id": rule_id, "deleted": True, "rev": rev}, outcome

        out, outcome = await _transact(coll, revs, work, tenant=tenant, rule_id=rule_id, op="delete")
        await outcome.publish()
        return out

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=tenant,
        action="identity_rule.delete",
        started_details=_started(
            rule_id,
            scope=current.get("scope"),
            subject=current.get("subject"),
            target=current.get("target"),
            verdict=current.get("verdict"),
            expires_at=current.get("expires_at"),
            reason=reason,
        ),
        perform=perform,
        completed_details=lambda r: {"rev": r["rev"]},
    )


# --- D1 acknowledge (round 2b) ------------------------------------------------------------------------


async def _load_exception(exceptions: Any, tenant: str, rule_id: str) -> dict[str, Any] | None:
    try:
        return await asyncio.wait_for(
            exceptions.find_one({"_id": rule_id, "tenant_id": tenant}), READ_TIMEOUT_SECONDS
        )
    except (PyMongoError, asyncio.TimeoutError) as exc:
        raise HTTPException(status_code=503, detail=_STORE_DOWN) from exc


async def acknowledge_more_than_group(rule_id: str, *, request: Request | None, principal: Identity) -> dict[str, Any]:
    """Record who accepted a D1 exception: one trail row ``identity_rule.more_than_group.acknowledged``, the
    ``ack`` on the exception and on the rule (while it exists), the inbox row acknowledged.

    The rule route and the bell's ``/inbox/{id}/ack`` both call this (one action, one audit row). Console session
    only. Idempotent: an exception already acknowledged answers ``already: true`` with no trail row; of two
    acknowledges at once one commits, the other's trail row is ``failed`` and it answers ``already: true``.
    """
    require_interactive_session(principal)
    tenant = _tenant(principal)
    coll, revs = _store()
    exceptions = _exceptions()
    current = await _load_exception(exceptions, tenant, rule_id)
    if current is None:
        await _load_one(coll, tenant, rule_id)  # 404 rule_not_found when there is no rule either
        raise HTTPException(
            status_code=409,
            detail={"code": "nothing_to_acknowledge", "message": "This rule gives no more than its person's groups."},
        )
    if current.get("ack") is not None:
        return {"rule_id": rule_id, "already": True, "ack": more_than_group.ack_out(current["ack"])}
    user_id, by_name = _actor(principal)
    ack = more_than_group.make_ack(current, user_id=user_id, by_name=by_name, now_ms=_now_ms())

    async def perform() -> dict[str, Any]:
        async def work(session: Any, _rev: int | None) -> dict[str, Any]:
            doc = await more_than_group.set_ack(exceptions, session, tenant=tenant, current=current, ack=ack)
            await coll.find_one_and_update({"_id": rule_id, "tenant_id": tenant}, {"$set": {"ack": ack}}, session=session)
            return doc

        doc = await _transact(
            coll, revs, work, tenant=tenant, rule_id=rule_id, op="acknowledge", bump_rev=False
        )
        await more_than_group.project(doc)
        return doc

    try:
        await guarded_admin_change(
            request,
            user_id=principal.user_id,
            tenant_id=tenant,
            action=more_than_group.ACK_ACTION,
            started_details=more_than_group.ack_trail(current, ack),
            perform=perform,
        )
    except more_than_group.AlreadyAcknowledged:
        fresh = await _load_exception(exceptions, tenant, rule_id)
        return {"rule_id": rule_id, "already": True, "ack": more_than_group.ack_out((fresh or {}).get("ack"))}
    return {"rule_id": rule_id, "already": False, "ack": more_than_group.ack_out(ack)}


@router.post("/{rule_id}/acknowledge")
async def acknowledge_identity_rule(
    rule_id: str,
    request: Request,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    """D1: an admin or superadmin accepts that this person rule gives more than the person's groups."""
    require_interactive_session(principal)  # first, as role_table.HANDLER_CHECKS says (also an exact entry)
    return await acknowledge_more_than_group(rule_id, request=request, principal=principal)
