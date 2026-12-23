"""PR16: format SIEM events as JSON / CEF / LEEF for off-box syslog (not a SIEM)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any


def _esc_cef(value: Any) -> str:
    s = "" if value is None else str(value)
    return (
        s.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def _esc_leef(value: Any) -> str:
    s = "" if value is None else str(value)
    return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("|", "\\|")


def _case_fields(event: dict[str, Any]) -> dict[str, str]:
    details = event.get("details") if isinstance(event.get("details"), dict) else {}
    hosts = details.get("hosts") or []
    if isinstance(hosts, list):
        host0 = str(hosts[0]) if hosts else ""
    else:
        host0 = str(hosts or "")
    files = details.get("files") or []
    sha256 = ""
    if isinstance(files, list) and files:
        f0 = files[0] if isinstance(files[0], dict) else {}
        sha256 = str(f0.get("sha256") or "")
    elif isinstance(details.get("sha256"), str):
        sha256 = details["sha256"]
    return {
        "case_id": str(details.get("case_id") or (event.get("source") or {}).get("mongo_id") or ""),
        "device_id": str(details.get("device_id") or ""),
        "hostname": str(details.get("hostname") or ""),
        "person": str(event.get("user_id") or details.get("person") or ""),
        "host": host0 or str(event.get("url") or ""),
        "sha256": sha256,
        "trace_id": str(details.get("trace_id") or ""),
        "tenant_id": str(event.get("tenant_id") or "global"),
        "event_type": str(event.get("event_type") or "event"),
    }


_CEF_SEVERITY = {"critical": 9, "warning": 6, "info": 3}


def _format_cef_notification(event: dict[str, Any]) -> str:
    d = event.get("details") or {}
    sev = _CEF_SEVERITY.get(str(d.get("severity") or "").lower(), 5)
    ext = " ".join(
        p
        for p in [
            f"cs1Label=problem_id cs1={_esc_cef(str(d.get('problem_id') or ''))}",
            f"cs2Label=category cs2={_esc_cef(str(d.get('category') or ''))}",
            f"cs3Label=state cs3={_esc_cef(str(d.get('state') or ''))}",
            f"cnt={int(d.get('occurrence') or 1)}",
            f"suser={_esc_cef(str(event.get('admin_user') or ''))}" if event.get("admin_user") else "",
            f"msg={_esc_cef(str(d.get('what_to_do') or ''))}" if d.get("what_to_do") else "",
            f"cs5Label=tenant_id cs5={_esc_cef(str(event.get('tenant_id') or 'global'))}",
        ]
        if p
    )
    title = str(d.get("title") or d.get("name") or "notification")
    return f"CEF:0|Amastan|AI-SWG|1.0|notification:{_esc_cef(str(d.get('name') or ''))}|{_esc_cef(title)}|{sev}|{ext}"


def format_cef(event: dict[str, Any]) -> str:
    """ArcSight CEF 0.x line for one SWG event (investigation_case or other)."""
    if event.get("event_type") == "notification":
        return _format_cef_notification(event)
    f = _case_fields(event)
    name = "One Story investigation case" if f["event_type"] == "investigation_case" else f["event_type"]
    ext = " ".join(
        [
            f"cs1Label=case_id cs1={_esc_cef(f['case_id'])}",
            f"cs2Label=device_id cs2={_esc_cef(f['device_id'])}",
            f"cs3Label=hostname cs3={_esc_cef(f['hostname'])}",
            f"suser={_esc_cef(f['person'])}",
            f"dst={_esc_cef(f['host'])}",
            f"fileHash={_esc_cef(f['sha256'])}" if f["sha256"] else "",
            f"cs4Label=trace_id cs4={_esc_cef(f['trace_id'])}",
            f"cs5Label=tenant_id cs5={_esc_cef(f['tenant_id'])}",
        ]
    )
    ext = " ".join(p for p in ext.split(" ") if p)
    return f"CEF:0|Amastan|AI-SWG|1.0|{_esc_cef(f['event_type'])}|{_esc_cef(name)}|5|{ext}"


def format_leef(event: dict[str, Any]) -> str:
    """IBM QRadar LEEF 2.0 line."""
    f = _case_fields(event)
    attrs = [
        f"devTime={datetime.now(timezone.utc).strftime('%b %d %Y %H:%M:%S')}",
        f"case_id={_esc_leef(f['case_id'])}",
        f"device_id={_esc_leef(f['device_id'])}",
        f"hostname={_esc_leef(f['hostname'])}",
        f"usrName={_esc_leef(f['person'])}",
        f"dst={_esc_leef(f['host'])}",
        f"tenant_id={_esc_leef(f['tenant_id'])}",
        f"trace_id={_esc_leef(f['trace_id'])}",
    ]
    if f["sha256"]:
        attrs.append(f"fileHash={_esc_leef(f['sha256'])}")
    return f"LEEF:2.0|Amastan|AI-SWG|1.0|{_esc_leef(f['event_type'])}|" + "\t".join(attrs)


def format_event_line(event: dict[str, Any], fmt: str) -> str:
    """Return one syslog message body for ``fmt`` in json|cef|leef."""
    fmt_n = (fmt or "json").strip().lower()
    if fmt_n == "cef":
        return format_cef(event)
    if fmt_n == "leef":
        return format_leef(event)
    return json.dumps(event, separators=(",", ":"), default=str)


# W9-1 (design §1): syslog severity from the event. details.severity first, then event_type.
_SEVERITY_BY_LEVEL = {
    "critical": 2,
    "high": 3,
    "error": 3,
    "warning": 4,
    "medium": 4,
    "info": 6,
    "low": 6,
}
_SEVERITY_BY_TYPE = {"block": 4, "offline_block": 4, "gap": 4, "audit_checkpoint": 6}


def event_syslog_severity(event: dict[str, Any]) -> int:
    """RFC 5424 severity (0-7) of one schema v1 event."""
    details = event.get("details") if isinstance(event, dict) else None
    if isinstance(details, dict):
        level = str(details.get("severity") or "").strip().lower()
        if level in _SEVERITY_BY_LEVEL:
            return _SEVERITY_BY_LEVEL[level]
    return _SEVERITY_BY_TYPE.get(str((event or {}).get("event_type") or ""), 5)


class SyslogLine(str):
    """A formatted event line that carries its syslog severity (and the event's own timestamp
    and type for the RFC 5424 header). Compares and hashes as the plain string."""

    severity: int = 5
    timestamp: str = "-"
    msgid: str = "-"

    def __new__(cls, text: str, *, severity: int = 5, timestamp: str = "-", msgid: str = "-"):
        obj = super().__new__(cls, text)
        obj.severity = severity
        obj.timestamp = timestamp
        obj.msgid = msgid
        return obj


def _printable_ascii(value: Any, limit: int) -> str:
    text = str(value or "")
    if not text or len(text) > limit or any(not (0x21 <= ord(c) <= 0x7E) for c in text):
        return "-"
    return text


def syslog_line(event: dict[str, Any], fmt: str) -> SyslogLine:
    """format_event_line plus the severity, timestamp and MSGID the frames need."""
    return SyslogLine(
        format_event_line(event, fmt),
        severity=event_syslog_severity(event),
        timestamp=_printable_ascii(event.get("timestamp"), 64),
        msgid=_printable_ascii(event.get("event_type"), 32),
    )


def syslog_frame_5425(
    message: str,
    *,
    severity: int,
    timestamp: str,
    hostname: str,
    msgid: str,
    facility: int = 16,
) -> bytes:
    """RFC 5425 frame: octet count, space, then one RFC 5424 message. No length cut, no BOM."""
    pri = facility * 8 + int(severity)
    msg = f"<{pri}>1 {timestamp or '-'} {hostname or '-'} amastan - {msgid or '-'} - {message}"
    raw = msg.encode("utf-8")
    return f"{len(raw)} ".encode() + raw


def syslog_frame(message: str, *, facility: int = 16, severity: int | None = None) -> bytes:
    """RFC 3164-style UDP/TCP frame (PRI + timestamp + host + tag + msg). The severity is the
    line's own (SyslogLine) unless given."""
    if severity is None:
        severity = getattr(message, "severity", 5)
    pri = facility * 8 + severity
    ts = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
    # Keep under common UDP MTU with headroom
    body = message if len(message) < 1200 else message[:1197] + "..."
    line = f"<{pri}>{ts} ai-swg amastan: {body}\n"
    return line.encode("utf-8", errors="replace")
