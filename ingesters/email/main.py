"""Email URL ingester — Redis stream queue + folder watcher."""

from __future__ import annotations

import asyncio
import email
import logging
import time
from email import policy
from pathlib import Path

from dedupe import claim_message, dedupe_hash_from_eml, open_dedupe_redis, release_dedupe_claim
from metrics import record_duplicate_skipped, record_enqueued, start_metrics_server
from processor import _queued_marker, process_eml_file
from stream_queue import ack_job, enqueue_eml, init_consumer_group, open_stream_redis, read_jobs_for_processing, recover_stuck_stream_cursor
from settings import METRICS_PORT, SMTP_ENABLED, SMTP_PORT, WATCH_DIR

logger = logging.getLogger(__name__)

# Jobs whose .eml vanished (duplicate enqueue after success) — ack after this many reads.
_STALE_MISSING_ACK_AFTER = 3
# Queued marker older than this is treated as a stranded enqueue (consumer never finished).
_STALE_QUEUED_MARKER_SEC = 120
_missing_file_attempts: dict[str, int] = {}


async def _read_eml_bytes(path: Path) -> bytes | None:
    try:
        return await asyncio.to_thread(path.read_bytes)
    except OSError:
        logger.exception("Failed to read %s", path)
        return None


async def _enqueue_path(
    path: Path,
    *,
    stream_redis,
    dedupe_redis,
    raw: bytes,
    digest: str | None,
) -> bool:
    message_id = (email.message_from_bytes(raw, policy=policy.default).get("Message-ID") or "").strip()
    msg_id = await enqueue_eml(
        stream_redis,
        filename=path.name,
        dedupe_hash=digest or "",
        message_id=message_id,
    )
    try:
        await asyncio.to_thread(_queued_marker(path).write_text, str(msg_id or ""), encoding="utf-8")
    except OSError:
        logger.exception("Failed to write enqueue marker for %s", path.name)
        return False
    record_enqueued()
    logger.info("Enqueued %s stream_id=%s", path.name, msg_id)
    return True


async def producer_watch_loop() -> None:
    """Enqueue new .eml files after dedupe check."""
    stream_redis = await open_stream_redis()
    dedupe_redis = await open_dedupe_redis()
    WATCH_DIR.mkdir(parents=True, exist_ok=True)

    while True:
        for path in sorted(WATCH_DIR.glob("*.eml")):
            if not path.is_file():
                continue

            marker = _queued_marker(path)
            if marker.exists():
                try:
                    queued_age = time.time() - marker.stat().st_mtime
                except OSError:
                    queued_age = 0
                if queued_age < _STALE_QUEUED_MARKER_SEC:
                    continue
                logger.warning(
                    "Stale enqueue marker for %s (age=%ds) — processing directly",
                    path.name,
                    int(queued_age),
                )
                try:
                    marker.unlink(missing_ok=True)
                except OSError:
                    continue
                raw = await _read_eml_bytes(path)
                if raw is None:
                    continue
                try:
                    await process_eml_file(path, redis=stream_redis, message_id="")
                except Exception:
                    logger.exception("Direct process failed for stale %s", path.name)
                continue

            raw = await _read_eml_bytes(path)
            if raw is None:
                continue

            digest = dedupe_hash_from_eml(raw)
            if digest is not None and not await claim_message(redis=dedupe_redis, digest=digest):
                if marker.exists():
                    continue
                # Prior claim without delivery — release and retry once.
                await release_dedupe_claim(redis=dedupe_redis, digest=digest)
                if digest is not None and not await claim_message(redis=dedupe_redis, digest=digest):
                    logger.info(
                        "Duplicate eml=%s digest=%s still claimed — processing directly",
                        path.name,
                        digest[:12],
                    )
                    record_duplicate_skipped()
                    try:
                        await process_eml_file(path, redis=stream_redis)
                    except Exception:
                        logger.exception("Direct process failed for duplicate %s", path.name)
                    continue

            if not await _enqueue_path(path, stream_redis=stream_redis, dedupe_redis=dedupe_redis, raw=raw, digest=digest):
                if digest:
                    await release_dedupe_claim(redis=dedupe_redis, digest=digest)

        await asyncio.sleep(1)


async def _should_ack_missing(filename: str, *, marker_gone: bool) -> bool:
    """Ack jobs whose .eml is gone — duplicate/stale after successful delivery."""
    if marker_gone:
        logger.warning("Acking job for missing eml (marker gone, likely delivered): %s", filename)
        _missing_file_attempts.pop(filename, None)
        return True
    key = filename
    _missing_file_attempts[key] = _missing_file_attempts.get(key, 0) + 1
    attempts = _missing_file_attempts[key]
    if attempts >= _STALE_MISSING_ACK_AFTER:
        logger.warning(
            "Acking stale job for missing eml (likely duplicate enqueue): %s attempts=%d",
            filename,
            attempts,
        )
        _missing_file_attempts.pop(key, None)
        return True
    logger.warning(
        "Missing eml file for %s (attempt %d/%d) — leaving pending for retry",
        filename,
        attempts,
        _STALE_MISSING_ACK_AFTER,
    )
    return False


async def consumer_loop() -> None:
    """Consume stream jobs and classify URLs."""
    from settings import CONSUMER_GROUP, CONSUMER_NAME

    stream_redis = await open_stream_redis()
    await init_consumer_group(stream_redis)
    recovered = await recover_stuck_stream_cursor(stream_redis)
    logger.info(
        "EMAIL consumer started (group=%s consumer=%s recovered=%d)",
        CONSUMER_GROUP,
        CONSUMER_NAME,
        recovered,
    )

    while True:
        try:
            jobs = await read_jobs_for_processing(stream_redis, count=5, block_ms=0)
        except Exception:
            logger.exception("EMAIL consumer read failed — retrying")
            await asyncio.sleep(2)
            continue
        if not jobs:
            await asyncio.sleep(0.5)
            continue
        logger.info("EMAIL consumer pulled %d jobs", len(jobs))
        for message_id, payload in jobs:
            filename = payload.get("filename", "")
            path = WATCH_DIR / filename
            if not path.is_file():
                marker_gone = not _queued_marker(path).exists()
                if await _should_ack_missing(filename, marker_gone=marker_gone):
                    await ack_job(stream_redis, message_id)
                continue
            try:
                ok = await process_eml_file(
                    path,
                    redis=stream_redis,
                    message_id=payload.get("message_id", ""),
                )
            except Exception:
                logger.exception("EMAIL job failed id=%s file=%s", message_id, filename)
                ok = False
            if ok:
                _missing_file_attempts.pop(filename, None)
                await ack_job(stream_redis, message_id)
            else:
                logger.warning(
                    "EMAIL job not acked (will retry) id=%s file=%s",
                    message_id,
                    filename,
                )


async def smtp_journal_server() -> None:
    """Minimal SMTP receiver — writes journal copies into the watch dir."""
    if not SMTP_ENABLED:
        return

    class Handler(asyncio.Protocol):
        def connection_made(self, transport):
            self.transport = transport
            self.buffer = b""
            self.state = "COMMAND"
            transport.write(b"220 ai-swg email ingester ESMTP\r\n")

        def data_received(self, data):
            self.buffer += data
            while self.buffer:
                if self.state == "DATA":
                    if b"\r\n.\r\n" not in self.buffer:
                        return
                    body, _, self.buffer = self.buffer.partition(b"\r\n.\r\n")
                    asyncio.get_event_loop().create_task(self._store_journal(body))
                    self.transport.write(b"250 OK\r\n")
                    self.state = "COMMAND"
                    continue

                if b"\r\n" not in self.buffer:
                    return
                line, _, self.buffer = self.buffer.partition(b"\r\n")
                cmd = line.decode("utf-8", errors="ignore").strip()
                upper = cmd.upper()
                if upper.startswith("EHLO") or upper.startswith("HELO"):
                    self.transport.write(b"250-ai-swg.local\r\n250 OK\r\n")
                elif upper.startswith("MAIL FROM"):
                    self.transport.write(b"250 OK\r\n")
                elif upper.startswith("RCPT TO"):
                    self.transport.write(b"250 OK\r\n")
                elif upper == "DATA":
                    self.transport.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    self.state = "DATA"
                elif upper.startswith("QUIT"):
                    self.transport.write(b"221 Bye\r\n")
                    self.transport.close()
                    return
                elif upper.startswith("RSET"):
                    self.state = "COMMAND"
                    self.transport.write(b"250 OK\r\n")
                elif upper.startswith("NOOP"):
                    self.transport.write(b"250 OK\r\n")
                else:
                    self.transport.write(b"502 Command not implemented\r\n")

        async def _store_journal(self, body: bytes):
            WATCH_DIR.mkdir(parents=True, exist_ok=True)
            ts = asyncio.get_event_loop().time()
            path = WATCH_DIR / f"journal-{int(ts * 1000)}.eml"
            path.write_bytes(body)

    loop = asyncio.get_running_loop()
    server = await loop.create_server(lambda: Handler(), "0.0.0.0", SMTP_PORT)
    logger.info("SMTP journal listening on %s", SMTP_PORT)
    async with server:
        await server.serve_forever()


async def main() -> None:
    logging.basicConfig(level=logging.INFO)
    start_metrics_server(METRICS_PORT)
    logger.info("Prometheus metrics on :%s/metrics", METRICS_PORT)
    tasks = [
        asyncio.create_task(producer_watch_loop(), name="email-producer"),
        asyncio.create_task(consumer_loop(), name="email-consumer"),
    ]
    if SMTP_ENABLED:
        tasks.append(asyncio.create_task(smtp_journal_server(), name="email-smtp"))
    await asyncio.gather(*tasks)


if __name__ == "__main__":
    asyncio.run(main())
