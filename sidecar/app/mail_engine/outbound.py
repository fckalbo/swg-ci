"""Outbound mail: SMTP submission to the customer's relay, retries, delivery log, idempotency."""

from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
import uuid
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import make_msgid
from typing import Any

from prometheus_client import Counter
from pymongo.errors import DuplicateKeyError

from .. import database
from . import egress_pin
from . import settings as mail_settings

logger = logging.getLogger(__name__)

_COLLECTION = "mail_deliveries"
RETRIES = 3
SMTP_TIMEOUT_S = 20.0
LOG_RETENTION_DAYS = 90

SENT_TOTAL = Counter("swg_mail_engine_sent_total", "Mails accepted by the relay", ["kind"])
FAILED_TOTAL = Counter("swg_mail_engine_failed_total", "Mails that failed after retries", ["kind", "reason"])

_last: dict[str, Any] = {"sent_at": None, "failed_at": None, "error": ""}


async def _backoff(seconds: float) -> None:
    """Retry wait (own function so tests can skip it without patching asyncio globally)."""
    await asyncio.sleep(seconds)


def last_status() -> dict[str, Any]:
    return dict(_last)


def _coll():
    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database[_COLLECTION]


async def ensure_indexes() -> None:
    coll = _coll()
    if coll is None:
        return
    await coll.create_index("idempotency_key", unique=True, sparse=True)
    await coll.create_index("created_at", expireAfterSeconds=LOG_RETENTION_DAYS * 86400)


def _clean_addrs(values: list[str]) -> list[str]:
    out = []
    for v in values or []:
        v = str(v).strip()
        if v and "@" in v and len(v) <= 254 and not any(c in v for c in " \r\n,;<>"):
            out.append(v)
    return out


MAX_ATTACH_BYTES = 20 * 1024 * 1024


def _build(
    s: dict[str, Any], to: list[str], subject: str, text: str, html: str | None, kind: str,
    attachments: list[dict[str, Any]] | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = subject.replace("\r", " ").replace("\n", " ")[:250]
    msg["From"] = s["from_addr"]
    msg["To"] = ", ".join(to)
    msg["Message-ID"] = make_msgid(domain=s["from_addr"].rpartition("@")[2] or None)
    msg["X-Amastan-Kind"] = kind
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    for a in attachments or []:
        maintype, _, subtype = str(a.get("content_type") or "application/octet-stream").partition("/")
        if not subtype or "\n" in maintype + subtype:
            maintype, subtype = "application", "octet-stream"
        name = str(a.get("filename") or "attachment").replace("\r", "").replace("\n", "")[:150]
        msg.add_attachment(a["data"], maintype=maintype, subtype=subtype, filename=name)
    return msg


class ClearLoginRefused(RuntimeError):
    """W9-5 §5.1: a login over a connection without TLS would send the password in clear."""


def login_without_tls(security: Any, username: Any, password: Any = None) -> bool:
    """True when ``security == "none"`` would carry a login (a user name, or a new password on save)."""
    return str(security or "") == "none" and bool(str(username or "").strip() or str(password or ""))


def _connect(s: dict[str, Any], ctx: ssl.SSLContext) -> smtplib.SMTP:
    """W9-5 (CTO Q13): the relay gets chat's destination check and pinned connect (egress_pin): one
    bounded lookup, every address checked (SIEM rule plus this box's own addresses), only those
    dialled. smtplib keeps the relay name as ``_host``, so implicit TLS and STARTTLS check the
    certificate against the name, not the address."""
    implicit_tls = s["security"] == "ssl"
    client: smtplib.SMTP = (smtplib.SMTP_SSL(timeout=SMTP_TIMEOUT_S, context=ctx) if implicit_tls
                            else smtplib.SMTP(timeout=SMTP_TIMEOUT_S))

    def _get_socket(host: str, port: int, timeout: float) -> Any:
        sock = egress_pin.connect(host, port, timeout)
        return ctx.wrap_socket(sock, server_hostname=host) if implicit_tls else sock

    client._get_socket = _get_socket  # type: ignore[method-assign]
    # smtplib sets _host (STARTTLS's server_hostname) only in __init__, which would connect at once
    # without the pin: set it to the relay name here.
    client._host = s["host"]
    try:
        client.connect(s["host"], int(s["port"]))
    except BaseException:
        client.close()
        raise
    return client


def _submit(s: dict[str, Any], msg: EmailMessage) -> None:
    if login_without_tls(s.get("security"), s.get("username")):
        raise ClearLoginRefused("security none cannot carry a login")  # before any connection
    ctx = ssl.create_default_context()
    client = _connect(s, ctx)
    with client:
        client.ehlo()
        if s["security"] == "starttls":
            client.starttls(context=ctx)
            client.ehlo()
        if s.get("username"):
            client.login(s["username"], s.get("password") or "")
        client.send_message(msg)


def _reason(exc: Exception) -> str:
    if isinstance(exc, ClearLoginRefused):
        return "clear_login_refused"
    if isinstance(exc, egress_pin.AddressRefused):
        return exc.code
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "auth_failed"
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "recipient_refused"
    if isinstance(exc, (smtplib.SMTPNotSupportedError,)) or "STARTTLS" in str(exc):
        return "tls_not_supported"
    if isinstance(exc, ssl.SSLError):
        return "tls_error"
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return "unreachable"
    return "smtp_error"


async def send(
    *, to: list[str], subject: str, text: str, html: str | None = None, kind: str = "notification",
    idempotency_key: str | None = None, attachments: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Send one mail. Same idempotency_key twice = sent once (restart-safe for the notification router)."""
    coll = _coll()
    recipients = _clean_addrs(to)
    now = datetime.now(UTC)
    row: dict[str, Any] = {
        "_id": uuid.uuid4().hex, "kind": kind, "to": recipients, "subject": subject[:250],
        "status": "queued", "attempts": 0, "created_at": now,
    }
    if idempotency_key:
        row["idempotency_key"] = idempotency_key[:200]
    if coll is not None:
        try:
            await coll.insert_one(row)
        except DuplicateKeyError:
            prev = await coll.find_one({"idempotency_key": row["idempotency_key"]})
            if prev and prev.get("status") == "sent":
                return _public(prev) | {"duplicate": True}
            row["_id"] = prev["_id"] if prev else row["_id"]

    async def _finish(status: str, **extra: Any) -> dict[str, Any]:
        row.update(status=status, **extra)
        if coll is not None:
            await coll.update_one({"_id": row["_id"]}, {"$set": {k: v for k, v in row.items() if k != "_id"}})
        return _public(row)

    if not recipients:
        return await _finish("failed", reason="no_valid_recipient")
    s = await mail_settings.load()
    if not (s.get("host") and s.get("from_addr")):
        return await _finish("failed", reason="not_configured")
    if login_without_tls(s.get("security"), s.get("username")):
        # W9-5 §5.1: also the .env bootstrap (REPORT_SMTP_STARTTLS=false with REPORT_SMTP_USER).
        FAILED_TOTAL.labels(kind, "clear_login_refused").inc()
        _last.update(failed_at=datetime.now(UTC).isoformat(), error="clear_login_refused")
        return await _finish("failed", reason="clear_login_refused")

    if sum(len(a.get("data") or b"") for a in attachments or []) > MAX_ATTACH_BYTES:
        return await _finish("failed", reason="attachment_too_large")
    if attachments:
        row["attachments"] = [str(a.get("filename") or "attachment")[:150] for a in attachments]  # names only
    msg = _build(s, recipients, subject, text, html, kind, attachments)
    reason, detail = "smtp_error", ""
    for attempt in range(1, RETRIES + 1):
        row["attempts"] = attempt
        try:
            await asyncio.to_thread(_submit, s, msg)
            SENT_TOTAL.labels(kind).inc()
            _last.update(sent_at=datetime.now(UTC).isoformat(), error="")
            return await _finish("sent", sent_at=datetime.now(UTC), message_id=msg["Message-ID"])
        except Exception as exc:  # noqa: BLE001 — every failure ends in the delivery log with a reason
            reason, detail = _reason(exc), str(exc)[:300]
            logger.warning("mail send attempt %d/%d failed: %s", attempt, RETRIES, reason)
            if reason in ("auth_failed", "recipient_refused", "tls_not_supported", "clear_login_refused"):
                break  # retrying does not fix these
            if attempt < RETRIES:
                await _backoff(2 ** attempt)
    FAILED_TOTAL.labels(kind, reason).inc()
    _last.update(failed_at=datetime.now(UTC).isoformat(), error=reason)
    return await _finish("failed", reason=reason, detail=detail)


def _public(row: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in row.items() if k not in ("_id",)}
    out["id"] = row.get("_id")
    for t in ("created_at", "sent_at"):
        if isinstance(out.get(t), datetime):
            out[t] = out[t].isoformat()
    return out


async def recent(limit: int = 50) -> list[dict[str, Any]]:
    coll = _coll()
    if coll is None:
        return []
    rows = await coll.find({}).sort("created_at", -1).limit(limit).to_list(length=limit)
    return [_public(r) for r in rows]
