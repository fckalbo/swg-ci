"""Console sign-in throttles (F-035, F-094).

Three counters of failed sign-ins, in Redis so every sidecar shares them:

- per account: from the 10th failure in 15 min, each further attempt on that account waits
  1 s, 2 s, 4 s ... (capped at 30 s) before it is checked. Never a lock: the right password
  still signs in, so a stranger cannot keep an admin out.
- per client address (the browser address, ``http_client_ip.console_client_ip``): 30 failures
  in 15 min and that address gets 429 until its window ends. Other addresses are not affected.
- global: more than 200 failures in 5 min across accounts opens one admin inbox alert.

Every attempt is counted before its password is checked (atomic INCR, review P1-1): attempts sent
in parallel each get their own count, so the 31st in flight is refused and the 11th is delayed
whatever the timing. A success then refunds its address count (successes are never counted) and
clears its account's counter. Windows are fixed: they start at the first count.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging

from . import database
from .redis_call import RedisUnavailableError, redis_call
from .redis_rate_limit import redis_rate_limit_count

logger = logging.getLogger(__name__)

ACCOUNT_WINDOW_SECONDS = 900
ACCOUNT_DELAY_AFTER_FAILURES = 10
ACCOUNT_DELAY_CAP_SECONDS = 30
ADDRESS_WINDOW_SECONDS = 900
ADDRESS_FAILURE_LIMIT = 30
SPRAY_WINDOW_SECONDS = 300
SPRAY_ALERT_THRESHOLD = 200
SPRAY_EVENT_NAME = "auth.login_spray"
SPRAY_INBOX_KEY = f"sec:{SPRAY_EVENT_NAME}"

_GLOBAL_KEY = "swg:login_fail:global"


# Refund one counted attempt (a success): never below 0, TTL kept.
_REFUND_LUA = """
local v = tonumber(redis.call('GET', KEYS[1]) or '0')
if v > 0 then
  return redis.call('DECR', KEYS[1])
end
return 0
"""


class AddressThrottled(Exception):
    """The client address reached ADDRESS_FAILURE_LIMIT failures in its window."""

    def __init__(self, retry_after: int = ADDRESS_WINDOW_SECONDS) -> None:
        super().__init__("too many failed sign-ins from this address")
        self.retry_after = retry_after


def _account_key(username: str) -> str:
    # Hashed: bounded key length whatever the submitted username is.
    digest = hashlib.sha256(username.encode("utf-8", "surrogatepass")).hexdigest()[:32]
    return f"swg:login_fail:acct:{digest}"


def _address_key(client_ip: str) -> str:
    return f"swg:login_fail:addr:{client_ip[:64]}"


async def _sleep(seconds: float) -> None:
    """Per-account wait (tests replace this)."""
    await asyncio.sleep(seconds)


def account_delay_seconds(failures: int) -> int:
    """1 s after 10 failures, then doubling, capped at 30 s."""
    if failures < ACCOUNT_DELAY_AFTER_FAILURES:
        return 0
    return min(ACCOUNT_DELAY_CAP_SECONDS, 2 ** (failures - ACCOUNT_DELAY_AFTER_FAILURES))


async def _window_left(key: str) -> int:
    """Seconds left in an address window, for Retry-After (review P4-1)."""
    try:
        ttl = int(await redis_call(database.redis_client.ttl, key))
    except Exception:
        return ADDRESS_WINDOW_SECONDS
    return ttl if 0 < ttl <= ADDRESS_WINDOW_SECONDS else ADDRESS_WINDOW_SECONDS


async def before_attempt(*, client_ip: str, username: str | None) -> None:
    """Count this attempt, then refuse a throttled address or wait out the account delay.

    Call ``record_success`` or ``record_failure`` after the check.

    Raises:
        AddressThrottled: more than ADDRESS_FAILURE_LIMIT counted attempts from the address.
        RedisUnavailableError, RedisCircuitOpenError, redis errors: callers fail closed (503).
    """
    if database.redis_client is None:
        raise RedisUnavailableError("Redis client not initialized")
    address = _address_key(client_ip)
    if await redis_rate_limit_count(address, ADDRESS_WINDOW_SECONDS) > ADDRESS_FAILURE_LIMIT:
        raise AddressThrottled(await _window_left(address))
    if username:
        earlier = await redis_rate_limit_count(_account_key(username), ACCOUNT_WINDOW_SECONDS) - 1
        delay = account_delay_seconds(earlier)
        if delay:
            await _sleep(delay)


async def record_failure(*, client_ip: str, username: str | None) -> None:
    """A failed check (already counted per address and account): count it for the spray alert."""
    _ = (client_ip, username)
    try:
        total = await redis_rate_limit_count(_GLOBAL_KEY, SPRAY_WINDOW_SECONDS)
    except Exception:
        # The attempt is refused anyway (401); a lost count only weakens the spray alert once.
        logger.warning("Sign-in failure not counted for the spray alert (Redis error)", exc_info=True)
        return
    if total == SPRAY_ALERT_THRESHOLD + 1:
        await _raise_spray_alert(total)


async def record_success(*, client_ip: str, username: str | None) -> None:
    """A good check: refund its address count (F-094) and clear its account's counter."""
    try:
        await redis_call(database.redis_client.eval, _REFUND_LUA, 1, _address_key(client_ip))
        if username:
            await redis_call(database.redis_client.delete, _account_key(username))
    except Exception:
        logger.warning("Sign-in success: counters not refunded (Redis error)", exc_info=True)


async def _raise_spray_alert(total: int) -> None:
    logger.warning(
        "Console sign-in spray: %d failed sign-ins in %d s across accounts",
        total,
        SPRAY_WINDOW_SECONDS,
    )
    try:
        from .notifications import inbox

        await inbox.upsert_firing(
            SPRAY_INBOX_KEY,
            source="sidecar",
            name=SPRAY_EVENT_NAME,
            severity="warning",
            summary=(
                f"More than {SPRAY_ALERT_THRESHOLD} failed console sign-ins in "
                f"{SPRAY_WINDOW_SECONDS // 60} minutes across accounts (password spraying?). "
                "Check the sign-in log and the source addresses."
            ),
        )
    except Exception:
        logger.warning("Sign-in spray inbox alert not written", exc_info=True)
