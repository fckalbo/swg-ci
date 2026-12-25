"""ME-6 / W9-5: named chat channels (Teams Workflows, Telegram, Google Chat, Slack, HTTPS webhook)
through Apprise, owned by the mail engine. Design: docs/design/w9-5-chat-channels.md. PagerDuty is
not a channel here: Alertmanager sends it (routing_key_file), so there is one path and never a
double page (CTO Q2); a stored PagerDuty link is listed as refused.

Channel URLs carry secrets (webhook tokens): stored encrypted with the engine key, shown as a label
without the secret, write-only like the SMTP password. Each type has a form; the server builds the
Apprise URL. One check (``check_url``: scheme allowlist, no ``verify=``, TLS on) runs at save, at
every read, for the MongoDB-down copy and right before Apprise; admin-given hosts also go through
the SIEM address check. A stored channel that fails it is listed as refused and never sent to.
Posts are rendered per channel by ``render`` (names replaced by a code unless the channel allows
them); the preview uses the same function. Each send lands in the mail delivery log (kind "chat")
with an idempotency key so a restart never double-posts.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import contextlib
import contextvars
import logging
import re
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl

from pymongo.errors import DuplicateKeyError

from .. import database
from . import direct_alerts, egress_pin, outbound
from . import settings as mail_settings

logger = logging.getLogger(__name__)
# Apprise logs full webhook URLs and payloads (webhook tokens) at debug level.
logging.getLogger("apprise").setLevel(logging.WARNING)

_DOC_ID = "chat_channels"
MAX_CHANNELS = 10
SEND_TIMEOUT_S = 30.0
RESOLVE_TIMEOUT_S = 10.0


@dataclass(frozen=True)
class ChannelType:
    id: str
    service: str
    schemes: tuple[str, ...]
    plugin: str
    admin_host: bool  # the admin typed the host: it goes through the SIEM address check


TYPES: dict[str, ChannelType] = {
    t.id: t
    for t in (
        ChannelType("teams", "Microsoft Teams", ("workflows", "workflow"), "NotifyWorkflows", True),
        ChannelType("telegram", "Telegram", ("tgram",), "NotifyTelegram", False),
        ChannelType("google_chat", "Google Chat", ("gchat",), "NotifyGoogleChat", False),
        ChannelType("slack", "Slack", ("slack",), "NotifySlack", False),
        ChannelType("webhook", "Webhook", ("jsons",), "NotifyJSON", True),
    )
}
_TYPE_BY_SCHEME = {s: t for t in TYPES.values() for s in t.schemes}
_PLAIN_HTTP = frozenset({"json", "xml", "form", "http"})
_LEGACY_TEAMS = frozenset({"msteams"})
# CTO Q2: Alertmanager's own PagerDuty receiver is the only PagerDuty path.
_ALERT_SERVICE = frozenset({"pagerduty"})
_ALERT_SERVICE_MSG = "PagerDuty is sent by the alert service"
_MAIL_OR_SMS = frozenset({
    "mailto", "mailtos", "smtp", "smtps", "ses", "sendgrid", "mailgun", "sparkpost", "smtp2go", "resend",
    "sns", "twilio", "sms", "msg91", "clicksend", "bulksms", "bulkvs", "sinch", "d7sms", "kavenegar",
    "msgbird", "plivo", "vonage", "nexmo", "smseagle", "voipms", "seven", "httpsms", "burstsms",
    "freemobile", "signal", "signals",
})
_LOCAL_ONLY = frozenset({"windows", "macosx", "dbus", "kde", "qt", "glib", "gnome"})
_SCHEME_RX = re.compile(r"^([a-z][a-z0-9+.-]{0,30})://", re.I)


class ChannelRefused(ValueError):
    """A channel link that may not be saved or sent to. ``code`` is fixed; the text never holds the
    URL, a token or a path (it may name the scheme or the host)."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        super().__init__(f"refused ({code}): {detail}")


class ChannelNotFound(LookupError):
    """W9-5b: no channel at this index (404)."""

    def __init__(self) -> None:
        super().__init__("no_such_channel: there is no channel at this index")


class ChannelMoved(LookupError):
    """W9-5b: the channel at this index is not the one the console showed (409): nothing changed."""

    def __init__(self) -> None:
        super().__init__("channel_moved: the channel at this index is another one; read the list again")


def _coll():
    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database[mail_settings._COLLECTION]


def _scheme(url: str) -> str:
    m = _SCHEME_RX.match(url or "")
    return m.group(1).lower() if m else ""


def _has_verify(url: str) -> bool:
    query = url.partition("?")[2].partition("#")[0]
    return any(k.strip().lower().lstrip("+-:") == "verify" for k, _v in parse_qsl(query, keep_blank_values=True))


def _parse(url: str):
    """Apprise's own parser (the class itself: a sender may wrap ``apprise.Apprise``)."""
    from apprise.apprise import Apprise as _Parser

    try:
        return _Parser.instantiate(url, suppress_exceptions=True)
    except Exception:  # noqa: BLE001 - any parse failure is "not a valid link"
        return None


def check_url(url: str) -> str:
    """The channel type of ``url``, or ``ChannelRefused`` (W9-5 §1.1). No network."""
    url = str(url or "").strip()
    scheme = _scheme(url)
    if not scheme:
        raise ChannelRefused("not_valid", "this is not a channel link")
    if scheme in _PLAIN_HTTP:
        raise ChannelRefused("plain_http", f"{scheme}:// posts over plain http; use an https link (Other webhook)")
    if scheme in _LEGACY_TEAMS:
        raise ChannelRefused("legacy_teams", "Office 365 connectors are retired; use a Teams Workflows link")
    if scheme in _ALERT_SERVICE:
        raise ChannelRefused("pagerduty_via_alert_service", _ALERT_SERVICE_MSG)
    if scheme in _MAIL_OR_SMS:
        raise ChannelRefused("mail_or_sms", f"{scheme}:// is mail or SMS; use the Email settings for mail")
    if scheme in _LOCAL_ONLY:
        raise ChannelRefused("local_only", f"{scheme}:// only shows on the appliance's own desktop")
    ctype = _TYPE_BY_SCHEME.get(scheme)
    if ctype is None:
        raise ChannelRefused("scheme_not_allowed", f"{scheme}:// is not an allowed channel type")
    if _has_verify(url):
        raise ChannelRefused("verify_param", "verify= is not allowed: certificates are always checked")
    plugin = _parse(url)
    if plugin is None or type(plugin).__name__ != ctype.plugin:
        raise ChannelRefused("not_valid", f"this is not a valid {ctype.service} link")
    if getattr(plugin, "verify_certificate", None) is not True:
        raise ChannelRefused("tls_verify_off", "certificate checks are off for this link")
    if ctype.id == "webhook" and getattr(plugin, "secure", False) is not True:
        raise ChannelRefused("tls_required", "the webhook must use https")
    if ctype.id == "slack" and str(getattr(plugin, "mode", "")) != "webhook":
        raise ChannelRefused("slack_bot_mode", "use a Slack incoming webhook, not a bot token")
    return ctype.id


async def _check_host(host: str, port: int) -> None:
    from ..workers import siem_forwarder

    try:
        addrs = await asyncio.wait_for(siem_forwarder._resolve_all(host, port), timeout=RESOLVE_TIMEOUT_S)
    except (OSError, UnicodeError, TimeoutError) as exc:
        raise ChannelRefused("cannot_resolve", f"cannot resolve {host} ({type(exc).__name__})") from None
    if not addrs:
        raise ChannelRefused("cannot_resolve", f"cannot resolve {host}")
    for addr in addrs:
        why = siem_forwarder._refused_reason(addr)
        if why:
            raise ChannelRefused("address_refused", f"{host} resolves to {why} address")


async def check_destination(url: str) -> str:
    """``check_url`` plus, for admin-given hosts, the SIEM address check (every resolved address)."""
    kind = check_url(url)
    if TYPES[kind].admin_host:
        plugin = _parse(url)
        host = str(getattr(plugin, "host", "") or "").strip("[]")
        if not host:
            raise ChannelRefused("not_valid", f"this is not a valid {TYPES[kind].service} link")
        await _check_host(host, int(getattr(plugin, "port", None) or 443))
    return kind


async def _gate(url: str) -> ChannelRefused | None:
    try:
        await check_destination(url)
    except ChannelRefused as exc:
        return exc
    return None


def mask(url: str) -> str:
    """scheme://host…/••••  (kept for older callers; ``label`` is what the list shows)."""
    m = re.match(r"^([a-z0-9+]+)://([^/]*)", url or "", re.I)
    if not m:
        return "••••"
    host = m.group(2)
    return f"{m.group(1)}://{host[:12]}{'…' if len(host) > 12 else ''}/••••"


def label(url: str) -> str:
    """Enough to recognise a channel, never a secret (W9-5 §3.4)."""
    scheme = _scheme(url) or "?"
    try:
        kind = check_url(url)
    except ChannelRefused:
        return f"{scheme}://••••"
    plugin = _parse(url)
    if kind in ("slack", "google_chat"):
        return mask(url)  # the workspace or space id, not the token
    if kind in ("teams", "webhook"):
        return f"{scheme}://{str(getattr(plugin, 'host', '') or '')[:40]}/••••"
    if kind == "telegram":
        targets = getattr(plugin, "targets", None) or []
        first = targets[0][0] if targets and isinstance(targets[0], tuple) else (targets[0] if targets else "")
        tail = str(first)[-4:]
        return f"tgram://••••/…{tail}" if tail else "tgram://••••"
    return f"{scheme}://••••"


def validate(urls: list[str]) -> list[str]:
    """Every link must pass ``check_url`` (raises ``ChannelRefused``, a ValueError)."""
    clean: list[str] = []
    for u in urls or []:
        u = str(u or "").strip()
        if not u:
            continue
        if len(clean) >= MAX_CHANNELS:
            raise ValueError(f"at most {MAX_CHANNELS} channels")
        check_url(u)
        clean.append(u)
    return clean


# --- forms (the server builds the Apprise URL) --------------------------------------------------

_TG_TOKEN_RX = re.compile(r"^\d{4,20}:[A-Za-z0-9_-]{20,100}$")
_TG_CHAT_RX = re.compile(r"^(-?\d{1,20}|@[A-Za-z0-9_]{4,64})$")


def _native(kind: str, link: Any) -> str:
    """The https link the service gave the admin, turned into its Apprise form by Apprise itself."""
    ctype = TYPES[kind]
    link = str(link or "").strip()
    if not link.lower().startswith("https://"):
        raise ChannelRefused("not_valid", f"paste the https link {ctype.service} gave you")
    if _has_verify(link):
        raise ChannelRefused("verify_param", "verify= is not allowed: certificates are always checked")
    plugin = _parse(link)
    if plugin is None or type(plugin).__name__ != ctype.plugin:
        hint = ""
        if kind == "teams" and "powerplatform.com" in link.lower():
            hint = " (this Teams link form is not supported yet)"
        raise ChannelRefused("not_valid", f"this is not a valid {ctype.service} link{hint}")
    return plugin.url(privacy=False)


def build_url(body: dict[str, Any]) -> str:
    """The Apprise URL for one form (W9-5 §1). An old-style ``{url}`` body is checked as it is."""
    if any(str(k).strip().lower().lstrip("+-:") == "verify" for k in body):
        raise ChannelRefused("verify_param", "verify is not a channel setting: certificates are always checked")
    kind = str(body.get("type") or "").strip()
    if kind == "pagerduty":
        raise ChannelRefused("pagerduty_via_alert_service", _ALERT_SERVICE_MSG)
    if not kind:
        url = str(body.get("url") or "").strip()
        check_url(url)
        return url
    if kind not in TYPES:
        raise ChannelRefused("scheme_not_allowed", "unknown channel type")
    if kind in ("teams", "google_chat", "slack"):
        url = _native(kind, body.get("webhook_url"))
    elif kind == "telegram":
        token, chat = str(body.get("bot_token") or "").strip(), str(body.get("chat_id") or "").strip()
        if not _TG_TOKEN_RX.match(token) or not _TG_CHAT_RX.match(chat):
            raise ChannelRefused("not_valid", "this is not a valid Telegram bot token and chat ID")
        url = f"tgram://{token}/{chat}"
    else:
        link = str(body.get("url") or "").strip()
        low = link.lower()
        if low.startswith("https://"):
            link = "jsons://" + link[len("https://"):]
        elif low.startswith(("http://", "json://")):
            raise ChannelRefused("plain_http", "the webhook must use https")
        url = link
    if check_url(url) != kind:
        raise ChannelRefused("not_valid", f"this is not a valid {TYPES[kind].service} link")
    return url


# --- names (W9-5b, CTO Q2) ------------------------------------------------------------------------

NAME_MAX = 64


def check_name(value: Any) -> str:
    """A channel's clear name (not secret), trimmed. The refusal never repeats the value: a pasted
    link must not reach a log or the trail through its error."""
    if not isinstance(value, str):
        raise ChannelRefused("name_not_text", "the name must be text")
    name = value.strip()
    if not name:
        raise ChannelRefused("name_empty", "the name is empty")
    if len(name) > NAME_MAX:
        raise ChannelRefused("name_too_long", f"the name is longer than {NAME_MAX} characters")
    if not name.isprintable():
        raise ChannelRefused("name_not_printable", "the name holds a control or invisible character")
    if "://" in name:
        raise ChannelRefused("name_looks_like_link", "this looks like a link; a link is never stored as a name")
    return name


# --- storage --------------------------------------------------------------------------------------


async def _read_doc() -> dict[str, Any]:
    coll = _coll()
    return (await coll.find_one({"_id": _DOC_ID}) if coll is not None else None) or {}


async def load() -> list[str]:
    """Every stored link, refused ones included (they stay listed until the admin removes them)."""
    coll = _coll()
    doc = await coll.find_one({"_id": _DOC_ID}) if coll is not None else None
    raw = mail_settings.decrypt((doc or {}).get("urls_enc", ""))
    try:
        urls = list(json.loads(raw)) if raw else []
    except ValueError:
        return []
    if coll is not None:
        # W6F-LABA-ALERTS (LABA-02): the copy MongoDBDown is posted from while the database is down.
        # W9-5: it keeps checked links only (remember_channels drops the others).
        direct_alerts.remember_channels(urls)
    return urls


async def channels() -> list[dict[str, Any]]:
    """The stored links with their type, check result, privacy switch and delivery status."""
    urls = await load()
    doc = await _read_doc()
    meta = doc.get("meta")
    if not isinstance(meta, list) or len(meta) != len(urls):
        meta = [{}] * len(urls)  # saved before W9-5 (or out of step): names off
    status = doc.get("status") if isinstance(doc.get("status"), dict) else {}
    rows: list[dict[str, Any]] = []
    for i, url in enumerate(urls):
        m = meta[i] if isinstance(meta[i], dict) else {}
        try:
            kind, refused = check_url(url), None
        except ChannelRefused as exc:
            kind, refused = None, exc
        cid = str(m.get("id") or f"legacy-{i}")
        rows.append({
            "index": i, "id": cid, "url": url, "type": kind, "refused": refused,
            "include_names": m.get("include_names") is True, "status": dict(status.get(cid) or {}),
            "name": m.get("name") if isinstance(m.get("name"), str) else None,
        })
    return rows


def _public_row(r: dict[str, Any]) -> dict[str, Any]:
    st, refused = r["status"], r["refused"]
    return {
        "index": r["index"], "id": r["id"], "type": r["type"],
        "service": TYPES[r["type"]].service if r["type"] else None,
        "label": label(r["url"]),
        "name": r.get("name"),
        "status": "refused" if refused else "ok",
        "refused_reason": refused.code if refused else None,
        "refused_message": str(refused) if refused else None,
        "include_names": r["include_names"],
        "last_attempt_at": st.get("last_attempt_at"), "last_sent_at": st.get("last_sent_at"),
        "last_result": st.get("last_result"), "last_error": st.get("last_error"),
    }


async def public() -> dict[str, Any]:
    return {"channels": [_public_row(r) for r in await channels()]}


async def _write(rows: list[dict[str, Any]], *, actor: str, links: bool = True) -> None:
    """Save the list. ``links=False`` (a rename) leaves the stored links and the MongoDB-down copy as they are."""
    coll = _coll()
    if coll is None:
        raise RuntimeError("Mongo unavailable: channels not saved")
    ids = [uuid.uuid4().hex[:12] if r["id"].startswith("legacy-") else r["id"] for r in rows]
    meta = [{"id": cid, "type": r["type"], "include_names": r["include_names"] is True, "name": r.get("name")}
            for cid, r in zip(ids, rows)]
    status = {cid: r["status"] for cid, r in zip(ids, rows) if r["status"]}
    urls = [r["url"] for r in rows]
    fields: dict[str, Any] = {"meta": meta, "status": status, "updated_at": datetime.now(UTC), "updated_by": actor}
    if links:
        fields["urls_enc"] = mail_settings.encrypt(json.dumps(urls))
    await coll.update_one({"_id": _DOC_ID}, {"$set": fields}, upsert=True)
    if links:
        direct_alerts.remember_channels(urls)


def _new_row(url: str, kind: str, name: str | None = None) -> dict[str, Any]:
    return {"id": uuid.uuid4().hex[:12], "url": url, "type": kind, "include_names": False, "status": {},
            "name": name}


async def save(urls: list[str], *, actor: str) -> dict[str, Any]:
    """Replace the whole list (every link checked; names off)."""
    clean = validate(urls)
    rows = [_new_row(u, await check_destination(u)) for u in clean]
    await _write(rows, actor=actor)
    return await public()


async def add_channel(body: dict[str, Any], *, actor: str) -> dict[str, Any]:
    """One channel from its form (and an optional clear name, W9-5b). Names start off; only the
    audited privacy switch turns them on."""
    form = {k: v for k, v in (body or {}).items() if v is not None}
    name = check_name(form.pop("name")) if "name" in form else None
    url = build_url(form)
    kind = await check_destination(url)
    rows = await channels()
    if len(rows) >= MAX_CHANNELS:
        raise ValueError(f"at most {MAX_CHANNELS} channels")
    await _write([*rows, _new_row(url, kind, name)], actor=actor)
    return await public()


async def add(url: str, *, actor: str) -> dict[str, Any]:
    return await add_channel({"url": url}, actor=actor)


async def replace_channel(index: int, body: dict[str, Any], *, actor: str) -> dict[str, Any]:
    """W9-5b (CTO Q1, Q2): a new link and/or a new name for the row at ``index`` whose id is
    ``body["id"]``. A new link is checked by the add path's own functions and is a new destination:
    the row keeps its id (and its name unless a new one is given), its status is dropped and names go
    back off. A name alone is a rename: the link is not re-checked or rewritten, status and names are
    kept. A stored refused row may be replaced or renamed."""
    form = {k: v for k, v in (body or {}).items() if v is not None}
    cid = str(form.pop("id", "") or "")
    name = check_name(form.pop("name")) if "name" in form else None
    if not form and name is None:
        raise ChannelRefused("nothing_to_change", "give a new link, a new name, or both")
    rows = await channels()
    if not 0 <= index < len(rows):
        raise ChannelNotFound()
    old = rows[index]
    if not cid or old["id"] != cid:
        raise ChannelMoved()
    if not form:  # a rename
        rows[index] = {**old, "name": name}
        await _write(rows, actor=actor, links=False)
        out = await public()
        out["changed"] = {"index": index, "id": out["channels"][index]["id"], "type": old["type"],
                          "name": name, "previous_name": old["name"], "renamed": True}
        return out
    url = build_url(form)
    kind = await check_destination(url)
    rows[index] = {**_new_row(url, kind, name if name is not None else old["name"]), "id": old["id"]}
    await _write(rows, actor=actor)
    out = await public()
    out["changed"] = {"index": index, "id": out["channels"][index]["id"], "type": kind,
                      "previous_type": old["type"],
                      "previous_refused_reason": old["refused"].code if old["refused"] else None,
                      "names_reset": True, "name": rows[index]["name"]}
    return out


async def remove(index: int, *, actor: str) -> dict[str, Any]:
    rows = await channels()
    if not 0 <= index < len(rows):
        raise ValueError("no such channel")
    del rows[index]
    await _write(rows, actor=actor)
    return await public()


async def set_privacy(index: int, include_names: bool, *, actor: str) -> dict[str, Any]:
    """Names on or off for one channel (the sidecar audits it)."""
    rows = await channels()
    if not 0 <= index < len(rows):
        raise ValueError("no such channel")
    previous = rows[index]["include_names"]
    rows[index]["include_names"] = include_names is True
    await _write(rows, actor=actor)
    out = await public()
    out["changed"] = {"index": index, "type": rows[index]["type"], "previous": previous,
                      "include_names": include_names is True}
    return out


async def _record_status(cid: str, result: dict[str, Any]) -> None:
    """Last attempt, last success, last result and reason code of one channel (R2)."""
    coll = _coll()
    if coll is None:
        return
    now = datetime.now(UTC).isoformat()
    st = {"last_attempt_at": now, "last_result": result["status"], "last_error": result.get("reason")}
    try:
        if result["status"] == "sent":
            st["last_sent_at"] = now
        else:
            st["last_sent_at"] = (((await _read_doc()).get("status") or {}).get(cid) or {}).get("last_sent_at")
        await coll.update_one({"_id": _DOC_ID}, {"$set": {f"status.{cid}": st}})
    except Exception:  # noqa: BLE001 - the post itself is in the delivery log; this is the list's view
        logger.warning("chat channel status not written", exc_info=True)


# --- rendering (the preview and the send use the same function) ----------------------------------

_PSEUDONYM_LABEL = b"amastan-chat-pseudonym-key-v1"
_EMAIL_RX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_DOMAIN_USER_RX = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9.-]{0,14}\\[A-Za-z0-9._$-]{1,64}")
_NO_KEY_CODE = "U-unavailable"

PREVIEW_ALERTS: tuple[dict[str, Any], ...] = (
    {
        "title": "[Amastan · Security] Files flagged as a possible data leak",
        "body": "Nadia Example (nadia.example@company.example) sent budget-2027.xlsx to files.example.net "
                "from PC-0001.\n\nData leak protection flags and alerts: it does not stop the upload.",
        "severity": "warning", "state": "open",
        "people": {"user": "Nadia Example", "upn": "nadia.example@company.example", "pc_owner": "Nadia Example"},
    },
    {
        "title": "[Amastan · System] Disk almost full",
        "body": "/var/log is 93 % full on this appliance.\n\nSeverity: critical",
        "severity": "critical", "state": "open",
    },
)
TEST_MESSAGE: dict[str, Any] = {
    "title": "[Amastan] Test message",
    "body": "This channel will receive System and Security problems from your Amastan appliance.",
}


def _pseudonym_key() -> bytes | None:
    """From the engine's own appliance key (never in the API); None when it cannot be read."""
    try:
        mail_settings._fernet()
        material = mail_settings._key_path().read_bytes().strip()
    except OSError:
        return None
    return hmac.new(material, _PSEUDONYM_LABEL, hashlib.sha256).digest() if material else None


def person_code(value: str, key: bytes | None) -> str:
    """Same person, same code on this box; not computable off the box. No key: no name, no code."""
    if not key:
        return _NO_KEY_CODE
    mac = hmac.new(key, value.strip().lower().encode("utf-8"), hashlib.sha256).digest()
    return f"U-{base64.b32encode(mac).decode('ascii')[:16]}"


def _scrub(text: str, people: dict[str, Any] | None, key: bytes | None) -> str:
    values = sorted({str(v).strip() for v in (people or {}).values() if str(v or "").strip()}, key=len, reverse=True)
    for v in values:
        code = person_code(v, key)
        text = re.sub(re.escape(v), code, text, flags=re.I)
        for part in v.split():
            if len(part) >= 3 and "@" not in part:
                text = re.sub(rf"\b{re.escape(part)}\b", code, text, flags=re.I)
    text = _EMAIL_RX.sub(lambda m: person_code(m.group(0), key), text)
    return _DOMAIN_USER_RX.sub(lambda m: person_code(m.group(0), key), text)


def render(alert: dict[str, Any], *, include_names: bool, key: bytes | None) -> dict[str, str]:
    """Title, body and Apprise type exactly as they are sent (W9-5 §3.1)."""
    title, body = str(alert.get("title") or ""), str(alert.get("body") or "")
    if not include_names:
        people = alert.get("people") if isinstance(alert.get("people"), dict) else None
        title, body = _scrub(title, people, key), _scrub(body, people, key)
    return {"title": title[:250], "body": body[:4000],
            "notify_type": notify_type_for(alert.get("severity"), alert.get("state"))}


def preview(kind: str, include_names: bool = False) -> dict[str, Any]:
    """What a channel of this type would receive, before it is saved (no secret needed)."""
    if kind not in TYPES:
        raise ChannelRefused("scheme_not_allowed", "unknown channel type")
    key = _pseudonym_key()
    names = include_names is True
    return {"type": kind, "service": TYPES[kind].service, "leaves_network": True, "include_names": names,
            "samples": [render(a, include_names=names, key=key) for a in PREVIEW_ALERTS]}


# W6F LABA-17: the alert's severity reaches the channel (Apprise colour / icon), not always "info".
_NOTIFY_TYPE_BY_SEVERITY = {"critical": "failure", "warning": "warning", "info": "info"}


def notify_type_for(severity: str | None, state: str | None = None) -> str:
    """Apprise notify type: critical → failure, warning → warning, cleared → success, else info."""
    if str(state or "").lower() == "cleared":
        return "success"
    return _NOTIFY_TYPE_BY_SEVERITY.get(str(severity or "").lower(), "info")


# --- sending ---------------------------------------------------------------------------------------


# --- connect-time pin (CTO Q10, ruling EGRESS-PIN) ----------------------------------------------
# Apprise posts with requests / urllib3, which resolves the host again when it connects: a name that
# answered a public address at the check could answer an internal one by then (DNS rebinding). During a
# chat send, urllib3's connect resolves the name once, every address must pass the SIEM check, and only
# those addresses are dialled. urllib3 still sends the name as SNI and Host and checks the certificate
# against it. Outside a chat send (the sidecar process imports this module too) urllib3 is untouched.
# The lookup, the check (SIEM rule plus this box's own addresses) and the dial are egress_pin's, shared
# with relay mail (CTO Q13). Container and data-plane ranges are the W9-1 egress rules' job (§1.5).
# Ruling W9-5 P3-FOLD: inside a send requests ignores the environment (trust_env off: no proxy, netrc
# or CA bundle from it), the rule of W9-1's exporter, so a proxy can never carry the post past the pin.
# A refusal by the pin is the channel's reason (address_refused, ...), with egress_pin's fixed phrase.

_SEND = threading.local()
_GUARD_LOCK = threading.Lock()
_ORIG_CREATE_CONNECTION: Any = None
_ORIG_SESSION_REQUEST: Any = None
# The pin's refusal codes for the post in progress; the list is shared with the worker threads, which
# run in a copy of the sending task's context (asyncio.to_thread, contextvars.copy_context).
_PIN_REFUSALS: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar("chat_pin_refusals",
                                                                                 default=None)


AddressRefused = egress_pin.AddressRefused


def _pinned_create_connection(address, *args, **kw):
    """Same signature as ``urllib3.util.connection.create_connection``."""
    if not getattr(_SEND, "depth", 0):
        return _ORIG_CREATE_CONNECTION(address, *args, **kw)
    from urllib3.util.connection import allowed_gai_family
    from urllib3.util.timeout import _DEFAULT_TIMEOUT

    timeout = args[0] if args else kw.get("timeout", _DEFAULT_TIMEOUT)
    source_address = args[1] if len(args) > 1 else kw.get("source_address")
    socket_options = args[2] if len(args) > 2 else kw.get("socket_options")
    host, port = address
    extra = {} if timeout is _DEFAULT_TIMEOUT else {"timeout": timeout}
    # One bounded lookup, every address checked (SIEM rule + this box's own addresses), only those dialled.
    try:
        return egress_pin.connect(host, port, source_address=source_address, socket_options=socket_options,
                                  family=allowed_gai_family(), **extra)
    except egress_pin.AddressRefused as exc:
        seen = _PIN_REFUSALS.get()
        if seen is not None:
            seen.append(exc.code)
        raise


def _session_request(self, *args, **kw):
    """``requests.Session.request``; inside a chat send the session does not trust the environment."""
    if getattr(_SEND, "depth", 0):
        self.trust_env = False
    return _ORIG_SESSION_REQUEST(self, *args, **kw)


def _install_connect_guard() -> None:
    global _ORIG_CREATE_CONNECTION, _ORIG_SESSION_REQUEST
    import requests
    import urllib3.util.connection as u3

    with _GUARD_LOCK:
        if u3.create_connection is not _pinned_create_connection:
            _ORIG_CREATE_CONNECTION = u3.create_connection
            u3.create_connection = _pinned_create_connection
        if requests.Session.request is not _session_request:
            _ORIG_SESSION_REQUEST = requests.Session.request
            requests.Session.request = _session_request


@contextlib.contextmanager
def _send_guard():
    """Every urllib3 connection this thread opens inside the block is pinned and checked."""
    _install_connect_guard()
    _SEND.depth = getattr(_SEND, "depth", 0) + 1
    try:
        yield
    finally:
        _SEND.depth -= 1


def _notify_one(url: str, title: str, body: str, notify_type: str) -> bool:
    import apprise

    with _send_guard():
        a = apprise.Apprise()
        a.add(url)
        # One server per Apprise: Apprise posts in this (guarded) thread, never in its own pool.
        return bool(a.notify(title=title[:250], body=body[:4000], notify_type=notify_type))


def _notify_sync(urls: list[str], title: str, body: str, notify_type: str = "info") -> bool:
    """The last step before Apprise: a link that fails ``check_url`` is dropped here too. Each link
    is posted by its own guarded worker (connect-time pin); the result is True only if all were."""
    clean: list[str] = []
    for u in urls:
        try:
            check_url(u)
        except ChannelRefused as exc:
            logger.warning("chat link refused before sending (%s)", exc.code)
            continue
        clean.append(u)
    if not clean:
        return False
    if len(clean) == 1:
        return _notify_one(clean[0], title, body, notify_type)
    with ThreadPoolExecutor(max_workers=len(clean), thread_name_prefix="chat-send") as pool:
        futures = [pool.submit(contextvars.copy_context().run, _notify_one, u, title, body, notify_type)
                   for u in clean]
        results = []
        for f in futures:
            try:
                results.append(f.result())
            except Exception as exc:  # noqa: BLE001 - one channel's failure is that channel's False
                logger.warning("chat post failed (%s)", type(exc).__name__)
                results.append(False)
    return all(results)


async def _send_one(row: dict[str, Any], alert: dict[str, Any], key: bytes | None) -> dict[str, Any]:
    why = row["refused"] or await _gate(row["url"])
    if why:
        result: dict[str, Any] = {"status": "refused", "reason": why.code}
    else:
        msg = render(alert, include_names=row["include_names"], key=key)
        refusals: list[str] = []
        token = _PIN_REFUSALS.set(refusals)
        try:
            ok = await asyncio.wait_for(
                asyncio.to_thread(_notify_sync, [row["url"]], msg["title"], msg["body"], msg["notify_type"]),
                timeout=SEND_TIMEOUT_S,
            )
        except Exception as exc:  # noqa: BLE001 - every failure is reported with a reason
            logger.warning("chat post failed: %s", type(exc).__name__)
            ok, result = False, {"status": "failed", "reason": "unreachable"}
        else:
            result = {"status": "sent"} if ok else {"status": "failed", "reason": "channel_refused"}
        finally:
            _PIN_REFUSALS.reset(token)
        if not ok and refusals:  # the pin refused the destination: say so, in its fixed phrase
            result = {"status": "failed", "reason": refusals[0], "detail": egress_pin.PHRASES[refusals[0]]}
    await _record_status(row["id"], result)
    return result


async def test_channel(index: int) -> dict[str, Any]:
    """Post the test message to one channel only (W9-5 §4)."""
    rows = await channels()
    if not 0 <= index < len(rows):
        raise ValueError("no such channel")
    row = rows[index]
    result = await _send_one(row, TEST_MESSAGE, _pseudonym_key())
    coll = outbound._coll()
    if coll is not None:
        await coll.insert_one({"_id": uuid.uuid4().hex, "kind": "chat_test", "to": [label(row["url"])],
                               "subject": TEST_MESSAGE["title"], "status": result["status"],
                               "reason": result.get("reason"), "attempts": 1, "created_at": datetime.now(UTC)})
    return {"index": index, "type": row["type"], **result}


async def notify(
    *,
    title: str,
    body: str,
    idempotency_key: str | None = None,
    severity: str | None = None,
    state: str | None = None,
    people: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """One post to every channel, each rendered with its own privacy switch. Refused channels are
    counted and skipped; every channel refused is a failure, never a silent success."""
    rows = await channels()
    coll = outbound._coll()
    row: dict[str, Any] = {"_id": uuid.uuid4().hex, "kind": "chat", "to": [label(r["url"]) for r in rows],
                           "subject": title[:250], "status": "queued", "attempts": 1, "created_at": datetime.now(UTC)}
    if idempotency_key:
        row["idempotency_key"] = idempotency_key[:200]
    if coll is not None:
        try:
            await coll.insert_one(row)
        except DuplicateKeyError:
            prev = await coll.find_one({"idempotency_key": row["idempotency_key"]})
            if prev and prev.get("status") == "sent":
                return {"status": "sent", "duplicate": True}
            row["_id"] = prev["_id"] if prev else row["_id"]

    async def finish(status: str, **extra: Any) -> dict[str, Any]:
        row.update(status=status, **extra)
        if coll is not None:
            await coll.update_one({"_id": row["_id"]}, {"$set": {k: v for k, v in row.items() if k != "_id"}})
        return {"status": status, **extra}

    if not rows:
        return await finish("failed", reason="no_channels")
    alert = {"title": title, "body": body, "severity": severity, "state": state, "people": people}
    key = _pseudonym_key()
    results = await asyncio.gather(*(_send_one(r, alert, key) for r in rows))
    refused = sum(1 for r in results if r["status"] == "refused")
    failed = [r for r in results if r["status"] == "failed"]
    extra = {"refused": refused} if refused else {}
    if refused == len(results):
        return await finish("failed", reason="channels_refused", **extra)
    if failed:
        return await finish("failed", reason=failed[0]["reason"], **extra)
    return await finish("sent", sent_at=datetime.now(UTC), **extra)
