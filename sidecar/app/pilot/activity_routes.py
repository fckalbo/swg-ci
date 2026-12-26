"""POST /pilot/activity/events: the endpoint activity ingest (W7 AS-2; design §3.7, §3.10).

The body is exactly the ``events`` section of the wire contract
(``pilot-connector/internal/activity/testdata/contract_v1.json``), and the answer is
``{accepted, duplicates, refused_not_enabled}``, which always adds up to the number of events (the
agent commits from its spool only when it does).

In order:
1. **TLS listener only**: the socket port (``scope["server"]``) must be ``SIDECAR_PILOT_TLS_PORT``
   (HAProxy :8443), never read from Host or X-Forwarded-*. Anything else is 404, on the :8010
   enrolment listener too, even for a safety-valve device and even with ``PILOT_HTTP_STRICT=0``.
2. The device token (``get_pilot_device``: a revoked device or an old token generation is 401).
3. Rate limit per device: one batch per ``MIN_INTERVAL_SECONDS``; 429 with ``Retry-After``.
4. Off (install flag 0, box switch off, or a licence without ``endpoint_activity``): 403
   ``ACTIVITY_OFF`` for the whole batch.
5. The body: at most ``MAX_BYTES`` and ``MAX_EVENTS``, no unknown field on the batch or an event: 422.
6. At most ``MAX_ROWS_PER_HOUR`` events per device per hour: 429 with ``Retry-After``.
7. Per event: the user must be enabled **now** (AS-1's policy), else it is dropped and counted in
   ``refused_not_enabled``. Times are corrected for the PC clock and clamped (``store.box_times``); an
   event already older than the retention is dropped and counted as accepted (handled: the agent may
   commit it). The rest is written once per ``event_id`` (``duplicates`` for a re-sent one).

Logs carry counts only: never a SID, an account, a path, a hash or an exception message.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from prometheus_client import Counter
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator

from .. import config, database
from ..correlation.store import person_principal
from ..endpoint_activity import policy, store as activity_store
from ..redis_call import redis_call
from .routes import get_pilot_device

logger = logging.getLogger(__name__)

# Contract v1 has no answer field for them (the answer counts them as accepted so the agent commits
# them; a v2 field is noted for W7). Counts only: no label.
swg_endpoint_activity_events_too_old_total = Counter(
    "swg_endpoint_activity_events_too_old_total",
    "Endpoint activity events already older than the retention when they arrived (answered as accepted, not stored)",
)

router = APIRouter(prefix="/pilot/activity", tags=["pilot-activity"])

# Contract v1 ``events.limits``.
MAX_EVENTS = 200
MAX_BYTES = 262144
MIN_INTERVAL_SECONDS = 10
MAX_ROWS_PER_HOUR = 5000
MAX_PATH = 1024
MAX_NAME = 256
_LIMITER_DOWN_RETRY_S = 30
_STORE_DOWN_RETRY_S = 30

HashStatus = Literal["ok", "too_large", "unavailable", "pending"]
_SHA256 = r"^([0-9a-fA-F]{64})?$"
_UUID = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
_STRICT = ConfigDict(extra="forbid", strict=True)


class Sensor(BaseModel):
    model_config = _STRICT
    etw_lost: int = Field(ge=0)
    dropped_full: int = Field(ge=0)
    dropped_age: int = Field(ge=0)
    deleted_on_off: int = Field(ge=0)
    storm_collapsed: int = Field(ge=0)
    source_restarts: int = Field(ge=0)


class Program(BaseModel):
    model_config = _STRICT
    name: str = Field(max_length=MAX_NAME)
    path: str = Field(max_length=MAX_PATH)
    sha256: str = Field(pattern=_SHA256)
    hash_status: HashStatus
    size: int = Field(ge=0)
    signature: Literal["embedded", "catalog", "unsigned", "invalid", "unknown"]
    publisher: str = Field(max_length=MAX_NAME)
    original_name: str = Field(max_length=MAX_NAME)
    from_removable: bool


class File(BaseModel):
    model_config = _STRICT
    name: str = Field(max_length=MAX_NAME)
    path: str = Field(max_length=MAX_PATH)
    size: int = Field(ge=0)
    sha256: str = Field(pattern=_SHA256)
    hash_status: HashStatus
    dest_class: Literal["usb", "sync_folder"]
    dest_label: str = Field(max_length=MAX_NAME)
    user_confidence: Literal["session", "console_guess"]


class Event(BaseModel):
    model_config = _STRICT
    event_id: str = Field(pattern=_UUID)
    seq: int = Field(ge=0)
    kind: Literal["program_start", "file_usb_write", "file_sync_write"]
    occurred_at: AwareDatetime
    last_at: AwareDatetime
    count: int = Field(ge=1)
    user_sid: str = Field(max_length=MAX_NAME)
    user_account: str = Field(max_length=MAX_NAME)
    session_id: int = Field(ge=0)
    program: Program | None = None
    file: File | None = None
    storm: bool

    @model_validator(mode="after")
    def _one_detail(self) -> "Event":
        if self.kind == "program_start":
            if self.program is None or self.file is not None:
                raise ValueError("program_start carries program and no file")
        elif self.file is None or self.program is not None:
            raise ValueError("a file event carries file and no program")
        return self


class Batch(BaseModel):
    model_config = _STRICT
    v: Literal[1]
    sent_at: AwareDatetime
    boot_id: str = Field(max_length=64)
    sensor: Sensor
    events: list[Event] = Field(max_length=MAX_EVENTS)


def _refuse(code: int, err: str, message: str, *, retry_after: int | None = None) -> HTTPException:
    headers = {"Retry-After": str(max(1, int(retry_after)))} if retry_after is not None else None
    return HTTPException(status_code=code, detail={"code": err, "message": message}, headers=headers)


def tls_listener_only(request: Request) -> None:
    """The data TLS listener only, from the socket. Never Host / X-Forwarded-*; never :8010."""
    port = (request.scope.get("server") or (None, None))[1]
    tls_port = int(getattr(config, "SIDECAR_PILOT_TLS_PORT", 0) or 0)
    if not tls_port or port != tls_port:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")


_WINDOW_LUA = """
local c = redis.call('INCRBY', KEYS[1], tonumber(ARGV[1]))
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
  ttl = tonumber(ARGV[2])
end
return {c, ttl}
"""


async def _window(key: str, by: int, window_s: int) -> tuple[int, int]:
    """``(count, seconds left)`` of a fixed window after adding ``by``. Raises when Redis cannot answer."""
    client = database.redis_client
    if client is None:
        raise RuntimeError("redis_unavailable")
    out = await redis_call(client.eval, _WINDOW_LUA, 1, key, str(int(by)), str(int(window_s)))
    return int(out[0]), int(out[1])


async def _limit(key: str, by: int, window_s: int, limit: int, message: str) -> None:
    try:
        count, left = await _window(key, by, window_s)
    except Exception as exc:  # noqa: BLE001 - the limiter fails closed
        logger.warning("endpoint activity rate limiter unavailable: %s", type(exc).__name__)
        raise _refuse(
            status.HTTP_503_SERVICE_UNAVAILABLE, "RATE_LIMIT_UNAVAILABLE", "Try again later.",
            retry_after=_LIMITER_DOWN_RETRY_S,
        ) from exc
    if count > limit:
        raise _refuse(status.HTTP_429_TOO_MANY_REQUESTS, "RATE_LIMITED", message, retry_after=max(1, left))


async def _read_capped(request: Request) -> bytes:
    too_big = _refuse(422, "BATCH_TOO_LARGE", f"A batch holds at most {MAX_BYTES} bytes.")
    length = request.headers.get("content-length") or ""
    if length.isdigit() and int(length) > MAX_BYTES:
        raise too_big
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > MAX_BYTES:
            raise too_big
    return bytes(buf)


# The contract's own field names. A key the PC sent that is not one of them (``extra_forbidden``) is
# input too, and is never echoed: its place in ``loc`` reads "?".
_CONTRACT_FIELDS = frozenset(
    name for model in (Batch, Sensor, Event, Program, File) for name in model.model_fields
)


def _loc_part(part: object) -> str:
    if isinstance(part, int) and not isinstance(part, bool):
        return str(part)
    text = str(part)
    return text if text in _CONTRACT_FIELDS else "?"


def _bad_batch(exc: ValidationError) -> HTTPException:
    """Where and what kind of error only: the input (paths, accounts, unknown key names) is never
    echoed back."""
    errors = [
        {"loc": [_loc_part(p) for p in e.get("loc", ())], "type": str(e.get("type") or "")} for e in exc.errors()[:10]
    ]
    return HTTPException(
        status_code=422, detail={"code": "BAD_BATCH", "message": "The batch does not match contract v1.", "errors": errors}
    )


async def _off(tenant: str) -> bool:
    if not policy.install_allowed():
        return True
    if not await policy.licensed_now():
        return True
    return not (await policy.load_settings(tenant)).box_on


def _row(ev: Event, *, tenant: str, device_id: str, hostname: str, occurred_box: datetime, last_box: datetime,
         skew_s: int, received_at: datetime) -> dict[str, Any]:
    row: dict[str, Any] = {
        "tenant_id": tenant,
        "device_id": device_id,
        "hostname": hostname,
        "event_id": ev.event_id.lower(),
        "seq": ev.seq,
        "kind": ev.kind,
        "person": person_principal(ev.user_account),
        "user_sid": ev.user_sid.strip().upper(),
        "occurred_at": ev.occurred_at.astimezone(timezone.utc),
        "occurred_at_box": occurred_box,
        "last_at": last_box,
        "received_at": received_at,
        "skew_s": skew_s,
        "count": ev.count,
        "storm": ev.storm,
    }
    if ev.program is not None:
        row["program"] = {**ev.program.model_dump(), "sha256": ev.program.sha256.lower()}
    if ev.file is not None:
        row["file"] = {**ev.file.model_dump(), "sha256": ev.file.sha256.lower()}
    return row


@router.post("/events")
async def post_activity_events(
    request: Request,
    _tls: None = Depends(tls_listener_only),
    device: dict[str, Any] = Depends(get_pilot_device),
) -> dict[str, int]:
    tenant = (device.get("tenant_id") or "global").strip() or "global"
    device_id = str(device["device_id"])
    await _limit(
        f"swg:pilot:activity:batch:{tenant}:{device_id}", 1, MIN_INTERVAL_SECONDS, 1,
        f"At most one batch every {MIN_INTERVAL_SECONDS} seconds.",
    )
    if await _off(tenant):
        raise _refuse(status.HTTP_403_FORBIDDEN, "ACTIVITY_OFF", "Endpoint activity recording is off on this appliance.")
    raw = await _read_capped(request)
    try:
        batch = Batch.model_validate_json(raw)
    except ValidationError as exc:
        raise _bad_batch(exc) from exc
    await _limit(
        f"swg:pilot:activity:rows:{tenant}:{device_id}", len(batch.events), 3600, MAX_ROWS_PER_HOUR,
        f"At most {MAX_ROWS_PER_HOUR} events an hour from one PC.",
    )
    settings = await policy.load_settings(tenant)
    try:
        people = await policy.people_now(tenant, settings) if settings.groups_on else policy.EnabledPeople()
        retention = await policy.retention_days_now()
    except Exception as exc:  # noqa: BLE001 - cannot decide who is enabled: store nothing, agent retries
        logger.warning("endpoint activity batch not taken (policy unreadable): %s", type(exc).__name__)
        raise _refuse(
            status.HTTP_503_SERVICE_UNAVAILABLE, "TRY_LATER", "Try again later.", retry_after=_STORE_DOWN_RETRY_S
        ) from exc
    from . import store as pilot_store

    endpoint = await pilot_store.get_endpoint(device_id=device_id, tenant_id=tenant) or {}
    hostname = str(endpoint.get("hostname") or "")[:255]
    received_at = datetime.now(timezone.utc)
    sent_at = batch.sent_at.astimezone(timezone.utc)
    refused = dropped_age = in_batch_dupes = 0
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for ev in batch.events:
        user = {"sid": ev.user_sid, "account": ev.user_account}
        if ev.session_id < 1 or policy.is_service_sid(ev.user_sid) or not people.matches(user, hostname=hostname):
            refused += 1
            continue
        event_id = ev.event_id.lower()
        if event_id in seen:
            in_batch_dupes += 1
            continue
        seen.add(event_id)
        occurred_box, last_box, skew_s = activity_store.box_times(
            ev.occurred_at.astimezone(timezone.utc), ev.last_at.astimezone(timezone.utc), sent_at, received_at
        )
        if activity_store.older_than_retention(occurred_box, received_at, retention):
            dropped_age += 1
            continue
        rows.append(_row(ev, tenant=tenant, device_id=device_id, hostname=hostname, occurred_box=occurred_box,
                         last_box=last_box, skew_s=skew_s, received_at=received_at))
    try:
        inserted, duplicates = await activity_store.insert_rows(rows)
    except activity_store.StoreUnavailable as exc:
        logger.warning("endpoint activity batch not stored: %s", type(exc).__name__)
        raise _refuse(
            status.HTTP_503_SERVICE_UNAVAILABLE, "TRY_LATER", "Try again later.", retry_after=_STORE_DOWN_RETRY_S
        ) from exc
    accepted = inserted + dropped_age
    duplicates = duplicates + in_batch_dupes
    answer = {"accepted": accepted, "duplicates": duplicates, "refused_not_enabled": refused}
    if dropped_age:  # after the store answered: a batch refused with 503 is sent again, never counted twice
        swg_endpoint_activity_events_too_old_total.inc(dropped_age)
    logger.info(
        "endpoint activity batch: %d accepted (%d older than the retention, not kept), %d duplicates, "
        "%d refused (not enabled)",
        accepted, dropped_age, duplicates, refused,
    )
    return answer
