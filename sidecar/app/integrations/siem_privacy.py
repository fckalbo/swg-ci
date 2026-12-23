"""W9-1 privacy filter per SIEM destination (R4; design docs/design/w9-1-siem-tls.md §4, §13.3).

A pure function with no I/O. It runs on the wire copy of every event before formatting (JSON,
CEF and LEEF alike), before the webhook POST and on the Test sample, so what the preview shows is
what leaves the box. Laws in scope: Morocco 09-08, Algeria 18-07, GDPR.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

# Values that name no person: kept readable.
_SENTINELS = frozenset({"system", "anonymous", "unknown", "unattributed", "unassigned"})
# Top-level and details fields that hold a user name, UPN or email.
_USER_TOP = ("user_id", "admin_user")
_USER_DETAILS = ("person", "assignee", "case_assignee", "acked_by", "user", "username", "upn", "email")
# Free text and links that can carry a name, a URL path or a token (§13.3): dropped when either
# user codes or no-path is on, sent only with both off.
_FREE_TEXT_DETAILS = ("page_text_excerpt", "evidence_uri", "notes", "filename_meta")
# Fields holding a URL whose path and query go under "no URL path".
_URL_DETAILS = ("raw_url", "url")
# "Blocks and incidents only" (Q5 ruled): kept types, plus dlp with verdict block.
_BLOCKS_ONLY_KEEP = frozenset({"block", "offline_block", "dlp_case", "investigation_case", "notification"})
# Never filtered: loss reports (R5) and the integrity anchor (no personal data).
_ALWAYS_SENT = frozenset({"gap", "audit_checkpoint"})


@dataclass(frozen=True)
class PrivacyPolicy:
    user_code: bool  # user names and UPNs -> stable per-destination code
    no_url_path: bool  # URLs -> scheme://host[:port]/ (no path, no query, no fragment)
    blocks_only: bool  # only blocks and incidents leave the box
    secret: bytes  # per-destination HMAC key (32 random bytes)

    @property
    def active(self) -> bool:
        return self.user_code or self.no_url_path or self.blocks_only


def user_code(value: str, secret: bytes) -> str:
    """``usr_`` + 64 bits of HMAC-SHA256: stable for one destination, unlinkable across them."""
    digest = hmac.new(secret, value.strip().casefold().encode("utf-8"), hashlib.sha256).hexdigest()
    return "usr_" + digest[:16]


def _code(value: Any, secret: bytes) -> Any:
    if not isinstance(value, str) or not value.strip():
        return value
    if value.strip().casefold() in _SENTINELS or value.startswith("usr_"):
        return value
    return user_code(value, secret)


def strip_url_path(value: Any) -> Any:
    """``scheme://host[:port]/`` for a URL; a bare host stays; anything after ``/``, ``?`` or ``#``
    of a scheme-less value is cut. Non-strings are returned unchanged."""
    if not isinstance(value, str) or not value:
        return value
    if "://" in value:
        try:
            parts = urlsplit(value)
        except ValueError:
            return ""
        return urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], "/", "", ""))
    for sep in ("/", "?", "#"):
        value = value.split(sep, 1)[0]
    return value


def apply_privacy(event: dict[str, Any], policy: PrivacyPolicy) -> dict[str, Any] | None:
    """The event as this destination may receive it, or None (not sent). Never mutates ``event``."""
    etype = str(event.get("event_type") or "")
    if etype in _ALWAYS_SENT:
        return event
    if policy.blocks_only:
        is_dlp_block = etype == "dlp" and str(event.get("verdict") or "").lower() == "block"
        if etype not in _BLOCKS_ONLY_KEEP and not is_dlp_block:
            return None
    if not (policy.user_code or policy.no_url_path):
        return event
    out = copy.deepcopy(event)
    details = out.get("details")
    if not isinstance(details, dict):
        details = {}
        if "details" in out:
            out["details"] = details
    for key in _FREE_TEXT_DETAILS:
        details.pop(key, None)
    if etype == "admin_action":
        # Free-form admin details often hold a user or a URL: only the action stays.
        kept = {"action": details["action"]} if "action" in details else {}
        details.clear()
        details.update(kept)
    if policy.user_code:
        for key in _USER_TOP:
            if key in out:
                out[key] = _code(out[key], policy.secret)
        for key in _USER_DETAILS:
            if key in details:
                details[key] = _code(details[key], policy.secret)
    if policy.no_url_path:
        if "url" in out:
            out["url"] = strip_url_path(out["url"])
        for key in _URL_DETAILS:
            if key in details:
                details[key] = strip_url_path(details[key])
        hosts = details.get("hosts")
        if isinstance(hosts, list):
            details["hosts"] = [strip_url_path(h) for h in hosts]
    return out
