"""W9-5b Part 3 (CTO Q3): one PagerDuty test page, sent by the mail engine. Design:
docs/design/w9-5b-chat-backend.md §3.

Alertmanager sends the real pages (W9-5 §6); this only proves that the saved integration key and region
are accepted by PagerDuty: an Events API v2 ``trigger`` to the saved region's endpoint, then a
``resolve`` with the same ``dedup_key``. The sidecars stay off the management egress (W9-1 §R4e), so
the engine sends it, through the connect-time pin of chat and relay mail (``chat._send_guard``:
``egress_pin.connect``, no proxy or CA bundle from the environment). The certificate is always checked.

The key is read from the ``alertmanager_pagerduty`` volume (read-only here), never from a request,
and never answered or logged. PagerDuty's answer body is never passed on: only a named code.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any

from . import chat, egress_pin

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT_S = 5.0
READ_TIMEOUT_S = 10.0
# One post: the pinned lookup (egress_pin.LOOKUP_TIMEOUT_S), the connect and the answer.
CALL_TIMEOUT_S = 25.0
SUMMARY = "Amastan test page: this checks the PagerDuty integration key and region. No action is needed."
SOURCE = "Amastan appliance"

# Ruling W9-5B TLS: a certificate that cannot be checked (or a refused handshake) is named, never
# "unreachable"; nothing was sent to that receiver.
TLS_PHRASE = "The receiver's certificate could not be checked or was refused"

NOT_READY = {
    "not_available": "PagerDuty through the alert service is not available on this layout",
    "not_configured": "no PagerDuty key saved",
    "key_unreadable": "the mail engine cannot read the saved PagerDuty key",
    "region_not_valid": "the saved PagerDuty region is not us or eu",
}


class NotReady(Exception):
    """Nothing was sent. ``code`` is a key of ``NOT_READY``; the message never holds the key."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"{code}: {NOT_READY[code]}")


def _saved() -> tuple[str, str]:
    """The saved key and region, from the files Alertmanager reads (one table: app/mail/pagerduty)."""
    from ..mail import pagerduty as files

    if not files.KEY_DIR.is_dir():
        raise NotReady("not_available")
    try:
        key = (files.KEY_DIR / files.KEY_NAME).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        raise NotReady("not_configured") from None
    except (OSError, UnicodeError):
        raise NotReady("key_unreadable") from None
    if not key:
        raise NotReady("not_configured")
    try:
        files.check_key(key)
    except ValueError:
        raise NotReady("key_unreadable") from None
    region = files.saved_region()
    if region not in files.REGIONS:
        raise NotReady("region_not_valid")
    return key, region


def _post(url: str, event: dict[str, Any]):
    """One post in this worker thread, pinned like a chat send; no redirect is followed."""
    import requests

    with chat._send_guard():
        return requests.post(url, json=event, timeout=(CONNECT_TIMEOUT_S, READ_TIMEOUT_S), allow_redirects=False)


def _accepted(answer) -> bool:
    if answer.status_code != 202:
        return False
    try:
        doc = answer.json()
    except ValueError:
        return False
    return isinstance(doc, dict) and doc.get("status") == "success"


async def _event(url: str, event: dict[str, Any]) -> dict[str, Any]:
    import requests

    refusals: list[str] = []
    token = chat._PIN_REFUSALS.set(refusals)
    try:
        answer = await asyncio.wait_for(asyncio.to_thread(_post, url, event), timeout=CALL_TIMEOUT_S)
    except (asyncio.TimeoutError, requests.RequestException, OSError) as exc:
        if refusals:  # the pin refused the destination: its own code and fixed phrase
            return {"result": "not_accepted", "reason": refusals[0], "http_status": None,
                    "detail": egress_pin.PHRASES[refusals[0]]}
        logger.warning("PagerDuty test page not delivered (%s)", type(exc).__name__)
        if isinstance(exc, requests.exceptions.SSLError):
            return {"result": "not_accepted", "reason": "tls_failed", "http_status": None, "detail": TLS_PHRASE}
        timed_out = isinstance(exc, (asyncio.TimeoutError, requests.Timeout))
        return {"result": "not_accepted", "reason": "timeout" if timed_out else "unreachable", "http_status": None}
    finally:
        chat._PIN_REFUSALS.reset(token)
    if _accepted(answer):
        return {"result": "accepted", "reason": None, "http_status": answer.status_code}
    reason = {400: "invalid_key", 429: "rate_limited"}.get(answer.status_code, "unexpected_answer")
    return {"result": "not_accepted", "reason": reason, "http_status": answer.status_code}


async def send_test() -> dict[str, Any]:
    """A trigger, then (only when it was accepted) a resolve with the same dedup_key."""
    from ..mail import pagerduty as files

    key, region = _saved()
    url = files.REGIONS[region]
    dedup = f"amastan-test-{uuid.uuid4().hex}"
    trigger = await _event(url, {
        "routing_key": key, "event_action": "trigger", "dedup_key": dedup,
        "payload": {"summary": SUMMARY, "source": SOURCE, "severity": "info"},
    })
    if trigger["result"] == "accepted":
        resolve = await _event(url, {"routing_key": key, "event_action": "resolve", "dedup_key": dedup})
        resolve.pop("detail", None)
    else:
        resolve = {"result": "not_sent", "reason": None, "http_status": None}
    logger.info("PagerDuty test page: trigger %s (%s), resolve %s (%s)", trigger["result"], trigger["reason"],
                resolve["result"], resolve["reason"])
    return {**trigger, "region": region, "dedup_key": dedup, "resolve": resolve}
