"""Internal routes the ai-guard container calls: pull policy, push events, counters, heartbeat.

The guard parses hostile input, so every body is ``extra="forbid"`` with bounded fields and no
field can carry prompt text. No route logs a body or a header value. An event names the keyword
rules that hit by id, never their phrases.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import time
import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .. import config, database
from ..dlp.verdict import settle_dlp_event
from ..licensing.store import get_active_lic_id
from ..redis_call import redis_call
from . import ai_chain, policy_store
from .catalogue import CatalogueError
from .gate import require_ai_guard
from .policy_store import build_policy  # noqa: F401  (stays importable from here)

logger = logging.getLogger(__name__)

MIN_TOKEN_LENGTH = 32
_PLACEHOLDERS = frozenset({"change-me", "changeme", "replace-me"})
HEARTBEAT_KEY = "swg:ai_guard:heartbeat"
EVENT_TENANT = "global"  # tenant_id of every stored AI event; the admin preview filters on it
EVENT_CHANNEL = "ai_prompt"
HEARTBEAT_TTL_S = 180
MAX_BATCH = 200
MAX_COUNT = 10_000_000
MAX_TS = 4_102_444_800.0  # year 2100
_ID_RE = r"^[a-z0-9_]{1,64}$"
_VERSION_RE = r"^[a-z0-9_.-]{1,64}$"
_HOST_RE = r"^[a-z0-9.-]{1,253}$"
_RULE_RE = r"^kw_[0-9a-f]{8}$"
_EXCEPTION_RE = r"^ex_[0-9a-f]{8}$"
MAX_RULES = 16


def _expected_token() -> str:
    """Same rules as dlp/engine_auth.py: unset or invalid config answers 503, never accepts."""
    token = (getattr(config, "AI_GUARD_INTERNAL_TOKEN", None) or "").strip()
    if (
        not token
        or token.lower() in _PLACEHOLDERS
        or token.startswith("__")
        or len(token) < MIN_TOKEN_LENGTH
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI_GUARD_INTERNAL_TOKEN is not configured",
        )
    return token


async def require_ai_guard_token(
    x_swg_internal_token: str | None = Header(default=None, alias="X-SWG-Internal-Token"),
) -> None:
    expected = _expected_token()
    provided = (x_swg_internal_token or "").strip()
    if not provided or not hmac.compare_digest(provided.encode(), expected.encode()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid internal token")


# Token first (an unauthenticated caller learns nothing about the module), then the module gate.
router = APIRouter(
    prefix="/internal/ai-guard",
    tags=["ai-guard-internal"],
    include_in_schema=False,
    dependencies=[Depends(require_ai_guard_token), Depends(require_ai_guard())],
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Identity(_Strict):
    source: Literal["agent", "ip"]
    hostname: str = Field(max_length=255)
    os_user: str = Field(max_length=255)
    device_id: str = Field(max_length=128)


class Detector(_Strict):
    type: str = Field(pattern=_ID_RE)
    certainty: Literal["near_certain", "likely"]
    count: int = Field(ge=0, le=MAX_COUNT)
    # True: the guard found more than 50 sure hits of this type in one text and built only 50 (count counts those)
    capped: bool = False


class Event(_Strict):
    id: uuid.UUID
    ts: float = Field(ge=0, le=MAX_TS)
    app: str = Field(pattern=_ID_RE)
    app_class: Literal["chat", "api", "coding", "mcp"]
    level: Literal["universal", "raw", "none"]
    client_ip: str = Field(max_length=64)
    identity: Identity
    # "allow" only with mode "preview" (only preview rules hit: what happened) or an exception (Plan 5 Task 5)
    decision: Literal["block", "record", "allow"]
    mode: Literal["enforce", "preview"] = "enforce"
    reason: str = Field(pattern=_ID_RE)
    detectors: list[Detector] = Field(max_length=32)
    masked_samples: list[Annotated[str, Field(max_length=120)]] = Field(max_length=5)
    reader_version: str = Field(pattern=_VERSION_RE)
    latency_ms: float = Field(ge=0, le=600_000)
    dest_host: str = Field(pattern=_HOST_RE)
    content_length: int = Field(ge=0, le=2**40)
    # Plan 5 Task 5, all defaulted: Plan 1 and Plan 4 events still validate.
    would: Literal["block", "record"] | None = None  # the action if every preview rule were enforced
    rules: list[Annotated[str, Field(pattern=_RULE_RE)]] = Field(default_factory=list, max_length=MAX_RULES)
    # What each rule in `rules` would do on its own (block | record; an exception's allow is in neither): the
    # admin's keyword preview counts these, so one rule's count is never another's outcome.
    rules_block: list[Annotated[str, Field(pattern=_RULE_RE)]] = Field(default_factory=list, max_length=MAX_RULES)
    rules_record: list[Annotated[str, Field(pattern=_RULE_RE)]] = Field(default_factory=list, max_length=MAX_RULES)
    exception: str | None = Field(default=None, pattern=_EXCEPTION_RE)
    drill: bool = Field(default=False, strict=True)  # Plan 5 Task 9 sets it on drill requests

    @field_validator("client_ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        return str(ipaddress.ip_address(v))

    @model_validator(mode="after")
    def _allow_is_explained(self):
        if self.decision == "allow" and self.mode != "preview" and self.exception is None:
            raise ValueError("an allow event needs mode preview or an exception")
        if self.mode == "preview" and (self.decision != "allow" or self.would is None):
            raise ValueError("a preview event lets the request through and says what it would do")
        block, record = set(self.rules_block), set(self.rules_record)
        if not (block | record) <= set(self.rules) or block & record:
            raise ValueError("rules_block and rules_record are rules that hit, each with one outcome")
        return self


class EventsIn(_Strict):
    events: list[Event] = Field(max_length=MAX_BATCH)


_Count = Annotated[int, Field(ge=0, le=MAX_COUNT)]


class CountRow(_Strict):
    app: str = Field(pattern=_ID_RE)
    checked: _Count
    blocked: _Count
    recorded: _Count
    cannot_check: _Count
    upload_unchecked: _Count


class CountersIn(_Strict):
    day: str
    counts: list[CountRow] = Field(max_length=MAX_BATCH)

    @field_validator("day")
    @classmethod
    def _day(cls, v: str) -> str:
        if len(v) != 10:
            raise ValueError("day must be YYYY-MM-DD")
        datetime.strptime(v, "%Y-%m-%d")
        return v


class Isolation(_Strict):
    ok: bool
    checked_at: float = Field(ge=0, le=MAX_TS)
    failures: list[Annotated[str, Field(max_length=256)]] = Field(max_length=32)


class HeartbeatIn(_Strict):
    workers: int = Field(ge=1, le=64)
    # How many worker sockets answered the gRPC health check at heartbeat time. Not checked
    # against workers here; the doctor compares the two.
    serving: int = Field(ge=0, le=64, strict=True)
    policy_version: str = Field(max_length=64)
    isolation: Isolation


@router.get("/policy")
async def get_policy() -> dict:
    try:
        return await policy_store.current_policy()
    except CatalogueError as exc:
        logger.error("ai-guard policy: catalogue unreadable (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="catalogue unavailable") from exc
    except policy_store.StoreUnreadable as exc:
        # One line, no traceback: the guard keeps its last good policy and retries.
        logger.warning("ai-guard policy: store unreadable (%s)", exc)
        raise HTTPException(status_code=503, detail="policy store unavailable") from exc


def _user_id(ev: Event) -> str:
    ident = ev.identity
    if ident.source == "agent" and ident.hostname and ident.os_user:
        return f"{ident.hostname}\\{ident.os_user}"
    return f"ip:{ev.client_ip}"


def _risk_action(ev: Event) -> str:
    """block -> block, record -> alert; an allow is an exception's ("exception") or a preview's ("preview"):
    neither is a violation, so Data leaks leaves them out."""
    if ev.decision == "block":
        return "block"
    if ev.decision == "record":
        return "alert"
    return "exception" if ev.exception else "preview"


REFUSED_KEY = "ai:events:refused"
REFUSED_SINCE_KEY = "ai:events:refused_since"


async def _note_refused() -> None:
    """Count a refused batch (chain append failed) and keep the time of the first refusal, for the doctor."""
    if database.redis_client is None:
        return
    try:
        await redis_call(database.redis_client.incr, REFUSED_KEY)
        await redis_call(database.redis_client.set, REFUSED_SINCE_KEY, str(time.time()), nx=True)
    except Exception as exc:  # noqa: BLE001 - the 503 is the answer; the counter is best effort
        logger.warning("ai-guard events: refusal counter not written (%s)", type(exc).__name__)


async def _clear_refused() -> None:
    if database.redis_client is None:
        return
    try:
        await redis_call(database.redis_client.delete, REFUSED_KEY, REFUSED_SINCE_KEY)
    except Exception as exc:  # noqa: BLE001
        logger.warning("ai-guard events: refusal counter not reset (%s)", type(exc).__name__)


@router.post("/events")
async def post_events(body: EventsIn) -> dict:
    lic_id = await get_active_lic_id() or "open-core"
    coll = database.dlp_events_collection
    if coll is None:
        await _note_refused()
        raise HTTPException(status_code=503, detail="event store unavailable")
    # The chain first, in one transaction: if it fails nothing is stored and the guard retries the batch.
    # Already-chained ids are skipped there and already-stored dlp_events below, so a retry never duplicates.
    try:
        await ai_chain.append_events([ev.model_dump(mode="json") for ev in body.events])
    except Exception as exc:  # noqa: BLE001 - class only: never the event
        logger.error("ai-guard events: chain append failed (%s)", type(exc).__name__)
        await _note_refused()
        raise HTTPException(status_code=503, detail="event store unavailable") from exc
    await _clear_refused()
    # Drill events (Plan 5 Task 9) stay in the chain: never in Data leaks, never counted.
    unique: dict[str, Event] = {}
    for ev in body.events:
        if not ev.drill:
            unique.setdefault(str(ev.id), ev)
    try:
        seen = await coll.find(
            {"channel": "ai_prompt", "correlation_id": {"$in": list(unique)}},
            {"correlation_id": 1},
        ).to_list(length=None) if unique else []
    except Exception as exc:  # noqa: BLE001
        logger.error("ai-guard events: lookup failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="event store unavailable") from exc
    already = {d.get("correlation_id") for d in seen}
    real = sum(1 for ev in body.events if not ev.drill)
    skipped = real - len([k for k in unique if k not in already])
    stored = 0
    for cid, ev in unique.items():
        if cid in already:
            continue
        try:
            await settle_dlp_event(
                correlation_id=str(ev.id),
                tenant_id=EVENT_TENANT,
                lic_id=lic_id,
                user_id=_user_id(ev),
                channel=EVENT_CHANNEL,
                verdict=ev.decision,
                triggered_rule=ev.reason,
                risk_action=_risk_action(ev),
                dest_host=ev.dest_host or None,
                content_length=ev.content_length,
                match_count=sum(d.count for d in ev.detectors),
                masked_samples=list(ev.masked_samples),
                scan_duration_ms=int(ev.latency_ms),
                scan_path="ai_guard",
                client_ip=ev.client_ip or None,
                device_id=ev.identity.device_id or None,
                extra={
                    "ts": ev.ts,
                    "app": ev.app,
                    "app_class": ev.app_class,
                    "level": ev.level,
                    "mode": ev.mode,
                    "would": ev.would,             # the admin keyword preview filters on rules ...
                    "rules": list(ev.rules),
                    "rules_block": list(ev.rules_block),   # ... and each rule's own outcome, which it counts
                    "rules_record": list(ev.rules_record),
                    "exception": ev.exception,
                    "identity": ev.identity.model_dump(),
                    "detectors": [d.model_dump() for d in ev.detectors],
                    "reader_version": ev.reader_version,
                    "latency_ms": ev.latency_ms,
                },
            )
            stored += 1
        except Exception as exc:  # noqa: BLE001 - report by class only, never the content
            logger.error("ai-guard events: store failed (%s)", type(exc).__name__)
            raise HTTPException(status_code=503, detail="event store unavailable") from exc
    logger.info("ai-guard events: stored=%d skipped=%d", stored, skipped)
    return {"stored": stored, "skipped": skipped}


@router.post("/counters")
async def post_counters(body: CountersIn) -> dict:
    coll = database.authenticated_collection("ai_usage_daily")
    if coll is None:
        raise HTTPException(status_code=503, detail="store unavailable")
    n = 0
    try:
        for row in body.counts:
            await coll.update_one(
                {"day": body.day, "app": row.app},
                {
                    "$inc": {
                        "checked": row.checked,
                        "blocked": row.blocked,
                        "recorded": row.recorded,
                        "cannot_check": row.cannot_check,
                        "upload_unchecked": row.upload_unchecked,
                    }
                },
                upsert=True,
            )
            n += 1
    except Exception as exc:  # noqa: BLE001
        logger.error("ai-guard counters: store failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="store unavailable") from exc
    logger.info("ai-guard counters: stored=%d", n)
    return {"stored": n}


@router.post("/heartbeat")
async def post_heartbeat(body: HeartbeatIn) -> dict:
    if database.redis_client is None:
        raise HTTPException(status_code=503, detail="store unavailable")
    try:
        await redis_call(
            database.redis_client.set,
            HEARTBEAT_KEY,
            json.dumps(body.model_dump(), separators=(",", ":")),
            ex=HEARTBEAT_TTL_S,
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("ai-guard heartbeat: store failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="store unavailable") from exc
    return {"ok": True}
