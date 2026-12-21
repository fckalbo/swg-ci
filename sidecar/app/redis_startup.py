"""Sidecar start-up steps that need Redis: run now, or once Redis answers (proof33 item 2d, diag18).

A uvicorn worker whose start-up raises makes gunicorn halt (exit 3), and Docker then restarts the whole
sidecar in a loop for as long as Redis is down: Health, the alert and notification paths and the
fail-closed classify answers all go with it. So the lifespan starts without Redis. Each step given to
``RedisStartup.run`` runs inline while Redis answers; a step met by an outage, and every Redis step
after it, waits for one background task that PINGs with bounded backoff and runs them, in order, once
Redis answers.

Every step is a one-shot that is safe to run again. None starts a background loop: the loops start
once in the lifespan and wait for Redis themselves, so nothing is started twice. Classify does not
wait for any of this: it fails closed while Redis is down, as before.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

from . import database
from .async_runtime import create_tracked_task
from .redis_call import REDIS_OUTAGE_ERRORS

# Retried with backoff like an outage (round 2, review P3): the active wildcards kept changing
# under the start-up repair (e.g. several sidecars starting at once). Never dropped.
TRANSIENT_STEP_ERRORS: tuple[type[BaseException], ...] = (
    *REDIS_OUTAGE_ERRORS,
    database.WildcardBasesSyncConflict,
)

logger = logging.getLogger(__name__)

TASK_NAME = "redis_startup_deferred"
# Bounded backoff between PINGs while deferred steps wait: 1 s, doubling, at most 15 s.
RETRY_FIRST_SECONDS = 1.0
RETRY_MAX_SECONDS = 15.0

StepFn = Callable[[], Awaitable[object]]


def _why(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"[:200]


class RedisStartup:
    """The lifespan's Redis steps: inline while Redis answers, otherwise deferred in order."""

    def __init__(self, *, redis_answered: bool) -> None:
        self.redis_up = bool(redis_answered)
        self.deferred: list[tuple[str, StepFn]] = []
        self.task: asyncio.Task | None = None

    async def run(self, name: str, step: StepFn) -> None:
        """Run ``step`` now while Redis answers; defer it (and every later step) on an outage.

        Errors other than a Redis outage propagate, as before: start-up still fails on a bug.
        """
        if self.redis_up:
            try:
                await step()
                return
            except TRANSIENT_STEP_ERRORS as exc:
                self.redis_up = False
                logger.warning(
                    "Start-up step %r met a Redis outage or a transient conflict (%s); it runs once Redis answers", name, _why(exc)
                )
        self.deferred.append((name, step))

    def start_deferred(self) -> asyncio.Task | None:
        """Start the single background task for the deferred steps (once; none when nothing waits)."""
        if not self.deferred or self.task is not None:
            return self.task
        logger.info(
            "Start-up steps waiting for Redis (retry %.0f s doubling to %.0f s): %s",
            RETRY_FIRST_SECONDS,
            RETRY_MAX_SECONDS,
            ", ".join(name for name, _ in self.deferred),
        )
        self.task = create_tracked_task(run_when_redis_answers(list(self.deferred)), name=TASK_NAME)
        return self.task


async def run_when_redis_answers(steps: list[tuple[str, StepFn]]) -> None:
    """PING with bounded backoff; once Redis answers, run each step once, in order.

    A step met by a new outage is retried from where it stopped after the next backoff. A step that
    fails for any other reason is logged and not retried (inline, that error would have failed start-up).
    Returns when every step has run, or when the process shuts down.
    """
    remaining = list(steps)
    delay = RETRY_FIRST_SECONDS
    while remaining:
        ev = database.shutdown_event
        if ev is not None and ev.is_set():
            return
        problem = await database.redis_ping_problem()
        while problem is None and remaining:
            name, step = remaining[0]
            try:
                await step()
            except TRANSIENT_STEP_ERRORS as exc:
                problem = _why(exc)
                logger.warning(
                    "Deferred start-up step %r met a Redis outage or a transient conflict after PING answered (%s); "
                    "retrying in %.1f s",
                    name,
                    problem,
                    delay,
                )
                break
            except Exception:
                logger.exception("Deferred start-up step %r failed; it is not retried", name)
            remaining.pop(0)
        if not remaining:
            logger.info(
                "Redis answers: deferred start-up steps done (%s)", ", ".join(name for name, _ in steps)
            )
            return
        logger.debug("Redis still not answering (%s); next try in %.1f s", problem, delay)
        await asyncio.sleep(delay)
        delay = min(delay * 2, RETRY_MAX_SECONDS)
