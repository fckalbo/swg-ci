"""W9-1e §12.1: the ``siem-exporter`` process, the only SIEM sender on an appliance.

It listens on nothing. It runs the SIEM forwarder (change streams, batching, replay, circuit),
the Test-request worker (§12.3) and the heartbeat (§13.11), behind its own Redis leader lock
``swg:siem:exporter:leader``. The compose healthcheck is ``python siem_exporter_main.py
--healthcheck``: the alive file in its tmpfs is younger than 60 s.
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
import time
from pathlib import Path

LEADER_KEY = "swg:siem:exporter:leader"
ALIVE_PATH = Path("/tmp/siem-exporter.alive")
ALIVE_MAX_AGE_SEC = 60.0
TICK_SEC = 10.0
TEST_POLL_SEC = 0.5
ELECTION_RETRY_SEC = 5.0

logger = logging.getLogger("siem_exporter")


def healthcheck(path: Path = ALIVE_PATH) -> int:
    """0 when the alive file was touched under 60 s ago, else 1 (missing counts as unhealthy)."""
    try:
        age = time.time() - path.stat().st_mtime
    except OSError:
        return 1
    return 0 if 0 <= age < ALIVE_MAX_AGE_SEC else 1


def _is_leader() -> bool:
    from app import database

    return bool(database.background_leader)


async def _heartbeat() -> None:
    from app.workers.siem_forwarder import write_exporter_heartbeat

    await write_exporter_heartbeat()


async def _test_once() -> bool:
    from app.workers.siem_forwarder import siem_test_worker_once

    return await siem_test_worker_once()


async def tick(alive: Path = ALIVE_PATH) -> None:
    """Touch the alive file; as leader, write the heartbeat and serve the Test queue. A failing
    step is logged and the next one still runs (the heartbeat going stale is what Health reads)."""
    try:
        alive.touch()
    except OSError:
        logger.error("alive file %s not touched", alive, exc_info=True)
    if not _is_leader():
        return
    try:
        await _heartbeat()
    except Exception:  # noqa: BLE001 - Health turns red from the stale heartbeat
        logger.warning("SIEM exporter heartbeat not written", exc_info=True)
    try:
        while await _test_once():
            pass
    except Exception:  # noqa: BLE001 - the route answers exporter_unavailable after its timeout
        logger.warning("SIEM Test worker failed", exc_info=True)


async def _election(stop: asyncio.Event) -> None:
    """Take the exporter lock, renew it while held, retry after a loss."""
    from app import database

    while not stop.is_set():
        try:
            if await database.acquire_background_leader_lock():
                database.background_leader = True
                logger.info("SIEM exporter holds %s", LEADER_KEY)
                await database.renew_background_leader_lock()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - demoted; nothing is sent until the lock is back
            database.background_leader = False
            logger.warning("SIEM exporter leader lock lost or unreachable", exc_info=True)
        try:
            await asyncio.wait_for(stop.wait(), timeout=ELECTION_RETRY_SEC)
        except asyncio.TimeoutError:
            pass


async def _ticker(stop: asyncio.Event) -> None:
    last_beat = 0.0
    while not stop.is_set():
        now = time.monotonic()
        if now - last_beat >= TICK_SEC:
            last_beat = now
            await tick()
        elif _is_leader():
            try:
                while await _test_once():
                    pass
            except Exception:  # noqa: BLE001
                logger.warning("SIEM Test worker failed", exc_info=True)
        try:
            await asyncio.wait_for(stop.wait(), timeout=TEST_POLL_SEC)
        except asyncio.TimeoutError:
            pass


async def _run() -> int:
    from app import config, database
    from app.workers.siem_forwarder import siem_forwarder_loop

    # This process's lock, never the sidecar's background leader (both run the same image).
    config.BACKGROUND_LEADER_LOCK_KEY = LEADER_KEY
    database.reset_leader_token()
    database.reset_shutdown_signal()
    stop = database.shutdown_event
    assert stop is not None
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)

    await database.init_redis()
    await database.init_mongo_worker()
    tasks = [
        asyncio.create_task(_election(stop), name="siem_exporter_election"),
        asyncio.create_task(_ticker(stop), name="siem_exporter_tick"),
        asyncio.create_task(siem_forwarder_loop(), name="siem_exporter_forwarder"),
    ]
    await stop.wait()
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    if database.background_leader:
        database.background_leader = False
        await database.release_background_leader_lock(swallow_errors=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--healthcheck"]:
        return healthcheck()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if (os.environ.get("SWG_SIEM_EXPORTER") or "").strip() != "1":
        # Fail closed: without the flag the forwarder would refuse every send anyway
        # (not_export_process); say so instead of running a second, idle sender.
        logger.error("siem_exporter_main needs SWG_SIEM_EXPORTER=1; not starting")
        return 2
    return asyncio.run(_run())


if __name__ == "__main__":
    raise SystemExit(main())
