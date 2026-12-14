"""ME-4 Inbound: the email-ingester pipeline running inside the mail engine.

Same code as `ingesters/email/` (copied into the image at MAIL_ENGINE_INGEST_DIR, one source of
truth): .eml drop folder → Redis stream → link classify → deliver / quarantine / dead-letter.
The hand-written SMTP journal listener is replaced by aiosmtpd (size limit, allowed sources,
atomic write). Off unless FF_MAIL_ENGINE_INBOUND=true; the deploy then stops email-ingester so
port 2525 is only ever served once.
"""

from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import logging
import os
import sys
import uuid
from pathlib import Path
from types import ModuleType
from typing import Any

logger = logging.getLogger(__name__)

_status: dict[str, Any] = {"enabled": False, "smtp": False, "error": ""}


def enabled() -> bool:
    return (os.getenv("FF_MAIL_ENGINE_INBOUND") or "").lower() in ("1", "true", "yes")


def status() -> dict[str, Any]:
    return dict(_status)


def _ingest_dir() -> Path:
    return Path(os.getenv("MAIL_ENGINE_INGEST_DIR", "/app/email_ingest"))


def load_ingester() -> ModuleType:
    """Import the ingester's main module under a unique name (its siblings are flat modules)."""
    d = _ingest_dir()
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))
    spec = importlib.util.spec_from_file_location("email_ingest_main", d / "main.py")
    if spec is None or spec.loader is None:
        raise RuntimeError(f"email ingester not found in {d}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _allowed_networks() -> list[ipaddress._BaseNetwork]:
    raw = os.getenv("EMAIL_SMTP_ALLOWED_SOURCES") or "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
    nets = []
    for part in raw.split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


class JournalHandler:
    """aiosmtpd handler: accept journal / BCC copies from allowed sources, write them for the watcher."""

    def __init__(self, watch_dir: Path, allowed: list[ipaddress._BaseNetwork]):
        self.watch_dir = watch_dir
        self.allowed = allowed

    def _peer_ok(self, session: Any) -> bool:
        try:
            ip = ipaddress.ip_address(str(session.peer[0]))
        except (ValueError, TypeError, IndexError):
            return False
        return any(ip in n for n in self.allowed)

    async def handle_MAIL(self, server, session, envelope, address, mail_options):  # noqa: N802 (aiosmtpd hook)
        if not self._peer_ok(session):
            logger.warning("SMTP journal refused from %s (not in EMAIL_SMTP_ALLOWED_SOURCES)", session.peer)
            return "550 5.7.1 Source not allowed"
        envelope.mail_from = address
        envelope.mail_options.extend(mail_options)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):  # noqa: N802 (aiosmtpd hook)
        if not self._peer_ok(session):
            return "550 5.7.1 Source not allowed"
        data = envelope.original_content or envelope.content or b""
        if isinstance(data, str):
            data = data.encode("utf-8", errors="replace")
        self.watch_dir.mkdir(parents=True, exist_ok=True)
        name = f"journal-{uuid.uuid4().hex}"
        tmp = self.watch_dir / f".{name}.part"
        # Write then rename: the watcher only picks up *.eml, never a half-written file.
        await asyncio.to_thread(tmp.write_bytes, data)
        await asyncio.to_thread(os.replace, tmp, self.watch_dir / f"{name}.eml")
        return "250 OK queued"


async def _smtp_server(watch_dir: Path) -> None:
    from aiosmtpd.smtp import SMTP

    port = int(os.getenv("EMAIL_SMTP_PORT", "2525"))
    limit = int(os.getenv("EMAIL_SMTP_MAX_BYTES", str(25 * 1024 * 1024)))
    handler = JournalHandler(watch_dir, _allowed_networks())
    loop = asyncio.get_running_loop()
    # Container-internal bind; the host side is published only on the data role by the deploy overlay.
    server = await loop.create_server(
        lambda: SMTP(handler, data_size_limit=limit, hostname="amastan-journal", enable_SMTPUTF8=True),
        host="0.0.0.0",  # noqa: S104 — inside the container only
        port=port,
    )
    _status["smtp"] = True
    logger.info("SMTP journal (aiosmtpd) listening on container port %s", port)
    async with server:
        await server.serve_forever()


def start(create_task) -> list[asyncio.Task]:
    """Start producer, consumer and (if EMAIL_SMTP_ENABLED) the SMTP journal listener."""
    if not enabled():
        return []
    try:
        ing = load_ingester()
    except Exception as exc:  # fail loud in /ready, keep outbound mail working
        _status.update(enabled=True, error=f"load: {exc}")
        logger.exception("mail-engine inbound could not load the ingester")
        return []
    _status.update(enabled=True, error="")
    tasks = [
        create_task(ing.producer_watch_loop(), name="mail-inbound-producer"),
        create_task(ing.consumer_loop(), name="mail-inbound-consumer"),
    ]
    if (os.getenv("EMAIL_SMTP_ENABLED") or "0").lower() in ("1", "true", "yes"):
        tasks.append(create_task(_smtp_server(Path(str(ing.WATCH_DIR))), name="mail-inbound-smtp"))
    # ME-5: Microsoft 365 sync feeds the same watch folder (runs only when configured in the UI).
    from . import sync_graph

    tasks.append(create_task(sync_graph.loop(), name="mail-inbound-graph-sync"))
    for t in tasks:
        t.add_done_callback(_on_task_done)
    return tasks


def _on_task_done(task: asyncio.Task) -> None:
    """A loop that ends on its own is a fault: surface it in /ready instead of dying silently."""
    if task.cancelled():
        return
    exc = task.exception()
    _status["error"] = f"{task.get_name()}: {exc!r}" if exc else f"{task.get_name()} stopped"
    logger.error("mail-engine inbound task ended: %s", _status["error"])
