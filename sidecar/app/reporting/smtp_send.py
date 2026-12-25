"""Outbound SMTP for report artifacts — real smtplib, honesty when unset."""

from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from .. import config
from ..mail_engine import egress_pin

logger = logging.getLogger(__name__)

REPORT_SMTP_TIMEOUT_S = 30


def _pinned_client(host: str, port: int, *, use_ssl: bool, context: ssl.SSLContext) -> smtplib.SMTP:
    """W9-SEC1 Q14: report mail sent straight to REPORT_SMTP_HOST gets the mail engine's destination
    check and pinned connect (W9-5 egress_pin): one bounded lookup, every address checked (SIEM rule
    plus this box's own addresses), only a checked address dialled. smtplib keeps the name as _host,
    so implicit TLS and STARTTLS check the certificate against the name, not the address."""
    client: smtplib.SMTP = (smtplib.SMTP_SSL(timeout=REPORT_SMTP_TIMEOUT_S, context=context) if use_ssl
                            else smtplib.SMTP(timeout=REPORT_SMTP_TIMEOUT_S))

    def _get_socket(h: str, p: int, timeout: float) -> Any:
        sock = egress_pin.connect(h, p, timeout)
        return context.wrap_socket(sock, server_hostname=h) if use_ssl else sock

    client._get_socket = _get_socket  # type: ignore[method-assign]
    # smtplib sets _host only in __init__, which would connect at once without the pin.
    client._host = host
    try:
        client.connect(host, port)
    except BaseException:
        client.close()
        raise
    return client


def smtp_configured() -> bool:
    return bool((getattr(config, "REPORT_SMTP_HOST", None) or "").strip())


def smtp_status() -> dict[str, Any]:
    from ..mail import client as mail_client

    if mail_client.enabled():
        return {
            "configured": True,
            "status": "ready",
            "via": "mail-engine",
            "honesty": "Report email goes through the mail engine (System › Settings › Email); each send is in Recent emails.",
        }
    host = (getattr(config, "REPORT_SMTP_HOST", None) or "").strip()
    if not host:
        return {
            "configured": False,
            "status": "not_configured",
            "honesty": (
                "REPORT_SMTP_HOST unset — report email stays on-appliance only. "
                "Set REPORT_SMTP_HOST/PORT/FROM to enable real SMTP."
            ),
        }
    return {
        "configured": True,
        "status": "ready",
        "host": host,
        "port": int(getattr(config, "REPORT_SMTP_PORT", 587) or 587),
        "from_addr": (getattr(config, "REPORT_SMTP_FROM", None) or "reports@localhost").strip(),
        "starttls": bool(getattr(config, "REPORT_SMTP_STARTTLS", True)),
        "honesty": "Outbound SMTP enabled for report attachments. left_network=true when sent.",
    }


def _send_sync(
    *,
    recipients: list[str],
    subject: str,
    body_text: str,
    attachment_path: str | None,
    attachment_name: str | None,
    content_type: str | None,
) -> dict[str, Any]:
    host = (getattr(config, "REPORT_SMTP_HOST", None) or "").strip()
    if not host:
        return {"ok": False, "error": "smtp_not_configured", "status": "not_configured"}
    port = int(getattr(config, "REPORT_SMTP_PORT", 587) or 587)
    from_addr = (getattr(config, "REPORT_SMTP_FROM", None) or "reports@localhost").strip()
    user = (getattr(config, "REPORT_SMTP_USER", None) or "").strip()
    password = getattr(config, "REPORT_SMTP_PASSWORD", None) or ""
    starttls = bool(getattr(config, "REPORT_SMTP_STARTTLS", True))
    use_ssl = bool(getattr(config, "REPORT_SMTP_SSL", False))

    to_list = [r.strip() for r in recipients if r and str(r).strip()]
    if not to_list:
        return {"ok": False, "error": "no_recipients", "status": "bad_request"}

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = ", ".join(to_list)
    msg["X-Amastan-Left-Network"] = "true"
    msg["X-Amastan-Artifact"] = "report"
    msg.set_content(body_text)

    if attachment_path:
        path = Path(attachment_path)
        if path.is_file():
            data = path.read_bytes()
            maintype, _, subtype = (content_type or "application/octet-stream").partition("/")
            if not subtype:
                maintype, subtype = "application", "octet-stream"
            msg.add_attachment(
                data,
                maintype=maintype,
                subtype=subtype,
                filename=attachment_name or path.name,
            )

    try:
        context = ssl.create_default_context()
        if use_ssl:
            with _pinned_client(host, port, use_ssl=True, context=context) as smtp:
                if user:
                    smtp.login(user, password)
                smtp.send_message(msg)
        else:
            with _pinned_client(host, port, use_ssl=False, context=context) as smtp:
                smtp.ehlo()
                if starttls:
                    try:
                        smtp.starttls(context=ssl.create_default_context())
                        smtp.ehlo()
                    except smtplib.SMTPNotSupportedError:
                        # Lab DebuggingServer has no STARTTLS — send plain.
                        pass
                if user:
                    smtp.login(user, password)
                smtp.send_message(msg)
    except egress_pin.AddressRefused as exc:
        # Nothing was dialled; the reason is a fixed code (never the address the name resolved to).
        logger.warning("report SMTP send refused host=%s: %s", host, exc.code)
        return {"ok": False, "error": exc.code, "status": "refused"}
    except Exception as exc:
        logger.exception("report SMTP send failed host=%s", host)
        return {"ok": False, "error": str(exc)[:200], "status": "smtp_error"}

    return {
        "ok": True,
        "status": "sent",
        "host": host,
        "port": port,
        "recipients": to_list,
        "left_network": True,
    }


async def send_report_email(
    *,
    recipients: list[str],
    subject: str,
    body_text: str,
    attachment_path: str | None = None,
    attachment_name: str | None = None,
    content_type: str | None = None,
) -> dict[str, Any]:
    from ..mail import client as mail_client

    if mail_client.enabled():
        return await _send_via_engine(
            recipients=recipients, subject=subject, body_text=body_text,
            attachment_path=attachment_path, attachment_name=attachment_name, content_type=content_type,
        )
    return await asyncio.to_thread(
        _send_sync,
        recipients=recipients,
        subject=subject,
        body_text=body_text,
        attachment_path=attachment_path,
        attachment_name=attachment_name,
        content_type=content_type,
    )


async def _send_via_engine(
    *, recipients: list[str], subject: str, body_text: str,
    attachment_path: str | None, attachment_name: str | None, content_type: str | None,
) -> dict[str, Any]:
    """ME-4: report mail through the mail engine (one outbound path, one delivery log)."""
    import base64

    from ..mail import client as mail_client

    to_list = [r.strip() for r in recipients if r and str(r).strip()]
    if not to_list:
        return {"ok": False, "error": "no_recipients", "status": "bad_request"}
    attachments = []
    if attachment_path and Path(attachment_path).is_file():
        data = await asyncio.to_thread(Path(attachment_path).read_bytes)
        attachments.append({
            "filename": attachment_name or Path(attachment_path).name,
            "content_type": content_type or "application/octet-stream",
            "data_b64": base64.b64encode(data).decode("ascii"),
        })
    try:
        res = await mail_client.send(to=to_list, subject=subject, text=body_text, kind="report",
                                     attachments=attachments)
    except Exception as exc:
        logger.warning("report mail via engine failed: %s", type(exc).__name__)
        return {"ok": False, "error": str(exc)[:200], "status": "smtp_error", "via": "mail-engine"}
    if res.get("status") == "sent":
        return {"ok": True, "status": "sent", "recipients": to_list, "left_network": True, "via": "mail-engine"}
    return {"ok": False, "error": res.get("reason") or "failed", "status": "smtp_error", "via": "mail-engine"}
