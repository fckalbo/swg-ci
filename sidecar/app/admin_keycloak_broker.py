"""Company identity provider for console sign-in (W9-4, Keycloak OIDC brokering).

Management-plane only (``ROUTER_GROUPS`` control + DataPlaneGuard). Superadmin. Gated by
``SWG_SSO_ENABLED``. Design: ``docs/design/w9-4-idp-broker.md`` §3.4, §4.

Path (a) (Q1): the sidecar never holds Keycloak identity-provider roles and makes no Keycloak
identity-provider call. It keeps the requested provider in MongoDB (``identity_broker``, in the
``mongodump --db=swg`` backup set) and asks the host agent to apply it
(``POST /v1/priv/keycloak-broker-apply`` → ``amastan-priv`` → keycloak-init as realm admin) or to
Test it (``POST /v1/priv/keycloak-broker-test``; keycloak-init fetches the discovery document from
the management egress). The sidecar never fetches the provider and never resolves its names
(W9-1 Q10); at save it only refuses address literals (``identity/broker_host.py``) and non-https URLs.

One document per Keycloak realm (``_id`` = the realm): the provider lives in the realm, and the
public sign-in state has no tenant to look up.

The client secret is write-only: stored as an AES-GCM ``enc:v1:`` blob keyed off the JWT private key
(``totp_crypto`` pattern), shown as a 12-character HMAC fingerprint, and sent only in the apply call.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from . import config, database, host_agent_client
from .admin_audit_chain import guarded_admin_change
from .admin_keycloak_ldap import SSO_OFF_DETAIL, require_sso_on, sso_off
from .auth import Identity, require_role
from .identity.broker_host import numeric_host_address, refused_host_reason
from .licensing.entitlements import env_pack_id

logger = logging.getLogger(__name__)

router = APIRouter()

COLLECTION = "identity_broker"
AUDIT_ACTION = "admin_keycloak_broker"
APPLY_PATH = "/v1/priv/keycloak-broker-apply"
TEST_PATH = "/v1/priv/keycloak-broker-test"
# The host agent runs keycloak-init (``docker compose run``); its own limits are below these.
APPLY_TIMEOUT_SECONDS = 150.0
TEST_TIMEOUT_SECONDS = 120.0

ALIAS_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
URL_FIELDS = ("issuer", "authorization_url", "token_url", "jwks_url")
# Fields whose change needs a new Test (the settings hash). The display name is not one.
_HASHED_FIELDS = (*URL_FIELDS, "client_id")

_ENC_PREFIX = "enc:v1:"
_NONCE_LEN = 12
_SECRET_INFO = b"amastan-idp-broker-client-secret-v1"
_FINGERPRINT_INFO = b"amastan-idp-broker-secret-fingerprint-v1"
_HKDF_SALT = b"amastan-idp-broker-hkdf-v1"

_AGENT_DOWN = "the appliance agent is not answering"
_AGENT_REFUSED = "the appliance agent refused the request"
_AGENT_UNREADABLE = "the appliance agent answered something unreadable"
_OTHER_REVISION = "the answer was for another revision of the settings; run it again"
_SECRET_REENTER = "the client secret cannot be read on this appliance; enter it again"
_HTTPS_CONSOLE = (
    "Company sign-in needs the console on https (the identity service would send people back to an "
    "http address). Switch the console to https first."
)
_STORE_DOWN = "The sign-in settings store (MongoDB) is not answering; nothing was changed."


# --- Validation -------------------------------------------------------------------------------


def validate_alias(alias: str) -> str:
    """``^[a-z][a-z0-9-]{1,30}[a-z0-9]$``, never containing ``ldap``, never ``master``."""
    a = str(alias or "")
    if not ALIAS_RE.match(a) or "ldap" in a or a == "master":
        raise ValueError(
            "short name: 3 to 32 lower-case letters, digits or '-', starting with a letter; "
            "not 'master' and not containing 'ldap'"
        )
    return a


def validate_provider_url(field: str, value: str) -> str:
    """https, a host, no credentials, no fragment, and no refused address literal (no lookup)."""
    raw = str(value or "").strip()
    try:
        parts = urlsplit(raw)
        host = parts.hostname or ""
        _ = parts.port
    except ValueError as exc:
        raise ValueError(f"{field}: not a readable URL") from exc
    if parts.scheme.lower() != "https":
        raise ValueError(f"{field}: must use https")
    if not host:
        raise ValueError(f"{field}: has no host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError(f"{field}: must not carry a user name or password")
    if parts.fragment or "#" in raw:
        raise ValueError(f"{field}: must not carry a fragment")
    reason = refused_host_reason(host)
    if reason:
        raise ValueError(f"{field}: refused host {host} ({reason})")
    if numeric_host_address(host) is None and "." not in host.rstrip("."):
        # Keycloak resolves provider names itself at sign-in: a dotless name is an internal service.
        raise ValueError(f"{field}: refused host {host} (a name without a dot: an internal service name)")
    return raw


class BrokerBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alias: str = Field(..., min_length=1, max_length=64)
    display_name: str = Field(..., min_length=1, max_length=64)
    issuer: str = Field(..., min_length=1, max_length=512)
    authorization_url: str = Field(..., min_length=1, max_length=512)
    token_url: str = Field(..., min_length=1, max_length=512)
    jwks_url: str = Field(..., min_length=1, max_length=512)
    client_id: str = Field(..., min_length=1, max_length=255)
    client_secret: str | None = Field(default=None, min_length=1, max_length=512)


def _checked_settings(body: BrokerBody) -> dict[str, str]:
    try:
        settings = {"alias": validate_alias(body.alias), "display_name": body.display_name.strip()}
        for field in URL_FIELDS:
            settings[field] = validate_provider_url(field, getattr(body, field))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    if not settings["display_name"]:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="display_name: required")
    settings["client_id"] = body.client_id.strip()
    return settings


# --- Secret custody (§4.2) ---------------------------------------------------------------------


@lru_cache(maxsize=4)
def _derived_keys(key_path: str) -> tuple[bytes, bytes]:
    path = Path(key_path)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[2] / path
    ikm = path.read_bytes()
    enc = HKDF(algorithm=hashes.SHA256(), length=32, salt=_HKDF_SALT, info=_SECRET_INFO).derive(ikm)
    mac = HKDF(algorithm=hashes.SHA256(), length=32, salt=_HKDF_SALT, info=_FINGERPRINT_INFO).derive(ikm)
    return enc, mac


def _keys() -> tuple[bytes, bytes]:
    return _derived_keys(str(config.JWT_PRIVATE_KEY_PATH))


def encrypt_secret(secret: str) -> str:
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(_keys()[0]).encrypt(nonce, secret.encode("utf-8"), None)
    return _ENC_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_secret(stored: str) -> str:
    """Clear secret; raises ``ValueError`` when the blob cannot be read with this box's key."""
    if not stored or not stored.startswith(_ENC_PREFIX):
        raise ValueError("no stored secret")
    try:
        blob = base64.urlsafe_b64decode(stored[len(_ENC_PREFIX) :].encode("ascii"))
        nonce, ct = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
        return AESGCM(_keys()[0]).decrypt(nonce, ct, None).decode("utf-8")
    except Exception as exc:  # noqa: BLE001 — InvalidTag, bad base64: same answer
        raise ValueError("stored secret unreadable") from exc


def secret_fingerprint(secret: str) -> str:
    return hmac.new(_keys()[1], secret.encode("utf-8"), hashlib.sha256).hexdigest()[:12]


def settings_hash(settings: dict[str, Any], fingerprint: str) -> str:
    material = {k: settings.get(k) for k in _HASHED_FIELDS}
    material["client_secret_fingerprint"] = fingerprint
    return hashlib.sha256(json.dumps(material, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# --- Store -------------------------------------------------------------------------------------


def _doc_id() -> str:
    return config.KEYCLOAK_REALM


def _collection():
    coll = database.authenticated_collection(COLLECTION)
    if coll is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_STORE_DOWN)
    return coll


async def _load(coll) -> dict[str, Any] | None:
    try:
        return await coll.find_one({"_id": _doc_id()})
    except Exception as exc:  # noqa: BLE001 — any driver error: the store is down
        logger.warning("identity_broker read failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_STORE_DOWN) from exc


async def _save(coll, doc: dict[str, Any]) -> None:
    await coll.replace_one({"_id": _doc_id()}, doc, upsert=True)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _present(doc: dict[str, Any] | None) -> bool:
    return bool(doc and doc.get("present"))


def _test_is_current(doc: dict[str, Any]) -> bool:
    t = doc.get("test") or {}
    return bool(t.get("ok")) and t.get("settings_hash") == doc.get("settings_hash")


def _applied(doc: dict[str, Any]) -> bool:
    return (doc.get("apply") or {}).get("applied_revision") == doc.get("revision")


# Ruling W9-4 LITE: Lite is frozen (its render has no truststore and no shared host check), so company
# sign-in is not available on the Lite pack. Same words as amastan-priv and both host agents.
LITE_DETAIL = "company sign-in is not available on Lite"


def on_lite() -> bool:
    """The Lite pack (``SWG_PACK=lite``; the Community pack runs layout lite too, and is not Lite)."""
    return env_pack_id() == "lite"


async def configured_alias(_tenant_id: str) -> str | None:
    """The configured provider's alias (``None``: none, or being removed). Raises when the store
    cannot be read (``console_role_map.broker_configured_alias``: the route answers 503)."""
    if on_lite():
        return None
    coll = database.authenticated_collection(COLLECTION)
    if coll is None:
        raise RuntimeError("identity_broker store unavailable")
    try:
        doc = await coll.find_one({"_id": _doc_id()})
    except Exception as exc:  # noqa: BLE001 — any driver error: the store is down
        raise RuntimeError("identity_broker store unavailable") from exc
    return str(doc["alias"]) if _present(doc) and doc.get("alias") else None


async def provider_enabled(_tenant_id: str, alias: str) -> bool:
    """Requested intent in MongoDB: this provider exists and is switched on. Raises when the store
    cannot be read (``console_role_map.broker_provider_enabled`` turns that into ``False``)."""
    if on_lite():
        return False
    coll = database.authenticated_collection(COLLECTION)
    if coll is None:
        raise RuntimeError("identity_broker store unavailable")
    doc = await coll.find_one({"_id": _doc_id()})
    return bool(_present(doc) and doc.get("enabled") is True and doc.get("alias") == alias)


def broker_authorize_params(alias: str) -> dict[str, Any]:
    """The one owner of the console's authorize parameters (ruling R2d): ``kc_idp_hint`` sends the
    person straight to the company provider; ``max_age`` is the brokered session cap, so Keycloak's
    re-authentication and the console cap cannot drift apart."""
    return {"kc_idp_hint": alias, "max_age": int(config.ADMIN_SSO_BROKER_MAX_AGE_SECONDS)}


async def public_sign_in_state() -> dict[str, Any]:
    """``GET /api/auth/broker-sign-in`` body. Reads MongoDB only; anything unreadable is "off"."""
    off = {
        "enabled": False,
        "display_name": None,
        "alias": None,
        "reachable": False,
        "reachable_source": "last_test",
        "checked_at": None,
        "local_sign_in": True,
        "authorize": None,
    }
    if sso_off() or on_lite():
        return off
    coll = database.authenticated_collection(COLLECTION)
    if coll is None:
        return off
    try:
        doc = await coll.find_one({"_id": _doc_id()})
    except Exception as exc:  # noqa: BLE001 — the sign-in page must still offer local sign-in
        logger.warning("identity_broker public read failed (%s)", type(exc).__name__)
        return off
    if not _present(doc):
        return off
    enabled = doc.get("enabled") is True and _applied(doc)
    test = doc.get("test") or {}
    alias = str(doc.get("alias") or "")
    return {
        **off,
        "enabled": enabled,
        "display_name": (doc.get("settings") or {}).get("display_name"),
        "alias": alias,
        "reachable": _test_is_current(doc),
        "checked_at": test.get("at"),
        "authorize": broker_authorize_params(alias) if enabled else None,
    }


# --- Views -------------------------------------------------------------------------------------


def _apply_view(doc: dict[str, Any]) -> dict[str, Any]:
    a = doc.get("apply") or {}
    requested = int(doc.get("revision") or 0)
    if a.get("applied_revision") == requested:
        state = "applied"
    elif a.get("revision") == requested and a.get("state") == "failed":
        state = "failed"
    else:
        state = "requested"
    return {
        "state": state,
        "requested_revision": requested,
        "applied_revision": a.get("applied_revision"),
        "at": a.get("at"),
        "detail": a.get("detail") or "",
    }


def _test_view(doc: dict[str, Any]) -> dict[str, Any]:
    t = doc.get("test") or {}
    if not t:
        return {"state": "untested", "ok": False, "detail": ""}
    if t.get("settings_hash") != doc.get("settings_hash"):
        return {"state": "untested", "ok": False, "detail": "the connection settings changed since the last Test"}
    return {k: t.get(k) for k in ("state", "ok", "revision", "at", "detail")}


def _secret_state(doc: dict[str, Any]) -> str:
    stored = doc.get("client_secret_enc") or ""
    if not stored:
        return "missing"
    try:
        decrypt_secret(stored)
    except ValueError:
        return "reenter"
    return "set"


def _redirect_uri(alias: str) -> str:
    return f"{config.OIDC_ISSUER_URL.rstrip('/')}/broker/{alias}/endpoint"


def _view(doc: dict[str, Any] | None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "sso_enabled": True,
        "https_console": _https_console(),
        "configured": _present(doc),
        "honesty": (
            "Company sign-in sends people to your identity provider through this appliance's "
            "identity service. Console roles come only from the groups you map for it; it never "
            "gives superadmin. Local sign-in keeps working when the provider is down. "
            "If the provider uses a private certificate authority, put its CA certificate in "
            "/var/lib/amastan/keycloak-truststore on the appliance, then restart the identity "
            "service (stack-restart from the appliance console); a new or replaced CA is not "
            "used before that restart."
        ),
    }
    if not doc:
        return out
    if not _present(doc):
        out["pending_removal"] = doc.get("alias")
        out["apply"] = _apply_view(doc)
        return out
    settings = doc.get("settings") or {}
    secret_state = _secret_state(doc)
    out.update(
        alias=doc.get("alias"),
        **{k: settings.get(k) for k in ("display_name", *URL_FIELDS, "client_id")},
        client_secret_set=secret_state == "set",
        client_secret_state=secret_state,
        client_secret_fingerprint=doc.get("client_secret_fingerprint") or None,
        redirect_uri=_redirect_uri(str(doc.get("alias"))),
        enabled=doc.get("enabled") is True,
        test=_test_view(doc),
        apply=_apply_view(doc),
    )
    return out


# --- Host agent --------------------------------------------------------------------------------


def _scrub(text: Any, secret: str | None) -> str:
    out = str(text or "")[:300]
    if secret:
        out = out.replace(secret, "[redacted]")
    return out


async def _agent(path: str, body: dict[str, Any], timeout: float, secret: str | None = None) -> dict[str, Any]:
    """One host-agent call. Transport problems become a plain ``failed`` answer, never raw errors."""
    try:
        out = await host_agent_client.host_agent_request("POST", path, body, timeout=timeout)
    except httpx.HTTPStatusError as exc:
        logger.warning("broker host agent %s: HTTP %s", path, exc.response.status_code if exc.response else "?")
        return {"state": "failed", "ok": False, "detail": _AGENT_REFUSED}
    except (httpx.HTTPError, OSError) as exc:
        logger.warning("broker host agent %s not answering (%s)", path, type(exc).__name__)
        return {"state": "failed", "ok": False, "detail": _AGENT_DOWN}
    except ValueError as exc:
        logger.warning("broker host agent %s answer unreadable (%s)", path, type(exc).__name__)
        return {"state": "failed", "ok": False, "detail": _AGENT_UNREADABLE}
    if not isinstance(out, dict):
        return {"state": "failed", "ok": False, "detail": _AGENT_UNREADABLE}
    result = {"state": str(out.get("state") or ""), "ok": out.get("ok") is True, "detail": _scrub(out.get("detail"), secret)}
    if out.get("revision") != body.get("revision"):
        return {"state": "failed", "ok": False, "detail": _OTHER_REVISION}
    return result


def _apply_request(doc: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """The full latest revision for keycloak-init (never a diff). Raises ``ValueError`` when the
    secret cannot be read on this box."""
    req: dict[str, Any] = {
        "revision": int(doc["revision"]),
        "alias": doc["alias"],
        "present": _present(doc),
        "enabled": doc.get("enabled") is True,
    }
    if not _present(doc):
        return req, None
    secret = decrypt_secret(doc.get("client_secret_enc") or "")
    req["settings"] = {**(doc.get("settings") or {}), "alias": doc["alias"], "client_secret": secret}
    return req, secret


class _ApplyFailed(Exception):
    def __init__(self, result: dict[str, Any]) -> None:
        super().__init__(result.get("detail") or "apply failed")
        self.result = result


async def _run_apply(request: Request, principal: Identity, coll, *, after_change: bool = True) -> dict[str, Any]:
    """Guarded ``op=apply``: send the latest revision to keycloak-init, record the outcome.
    Returns the apply view; never raises for an apply that failed. A trail outage is a 503 for
    "Apply again"; after a saved change it is reported in the apply view instead."""
    doc = await _load(coll)
    if not doc:
        return {"state": "requested", "detail": "nothing to apply"}
    revision = int(doc.get("revision") or 0)

    async def perform() -> dict[str, Any]:
        current = await coll.find_one({"_id": _doc_id()}) or doc
        try:
            body, secret = _apply_request(current)
        except ValueError:
            result = {"state": "failed", "detail": _SECRET_REENTER}
        else:
            result = await _agent(APPLY_PATH, body, APPLY_TIMEOUT_SECONDS, secret)
            if result["state"] not in ("applied", "failed"):
                result = {"state": "failed", "detail": _AGENT_UNREADABLE}
        rev = int(current.get("revision") or 0)
        prior = current.get("apply") or {}
        record = {
            "state": result["state"],
            "revision": rev,
            "applied_revision": rev if result["state"] == "applied" else prior.get("applied_revision"),
            "at": _now_iso(),
            "detail": "" if result["state"] == "applied" else result.get("detail") or "",
        }
        if result["state"] == "applied" and not _present(current):
            await coll.delete_one({"_id": _doc_id()})  # removal done: nothing left to show
        else:
            await coll.update_one({"_id": _doc_id()}, {"$set": {"apply": record}})
        if result["state"] != "applied":
            raise _ApplyFailed(record)
        return record

    try:
        record = await guarded_admin_change(
            request,
            user_id=principal.user_id,
            tenant_id=_tenant(principal),
            action=AUDIT_ACTION,
            started_details={"op": "apply", "alias": doc.get("alias"), "revision": revision},
            perform=perform,
            completed_details=lambda r: {"applied_revision": r.get("applied_revision")},
        )
    except _ApplyFailed as exc:
        record = exc.result
    except HTTPException as exc:
        if exc.status_code != status.HTTP_503_SERVICE_UNAVAILABLE or not after_change:
            raise
        # The change itself is saved; only its apply could not be audited, so it did not run.
        return {"state": "requested", "requested_revision": revision, "detail": "the admin trail is unavailable; press Apply again"}
    after = await coll.find_one({"_id": _doc_id()})
    if after:
        return _apply_view(after)
    return {"state": record["state"], "requested_revision": revision, "applied_revision": revision, "at": record["at"], "detail": ""}


# --- Routes ------------------------------------------------------------------------------------


def _tenant(principal: Identity) -> str:
    return (principal.tenant_id or "global").strip() or "global"


def _https_console() -> bool:
    return config.OIDC_ISSUER_URL.lower().startswith("https://")


def _preflight():
    """Steps 1-3 of every mutation (§4.1): SSO on (409), https console (409), store (503). First of
    all, Lite (409, ruling W9-4 LITE): nothing is read, written or asked of the host agent."""
    if on_lite():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=LITE_DETAIL)
    require_sso_on()
    if not _https_console():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_HTTPS_CONSOLE)
    return _collection()


def _required(doc: dict[str, Any] | None) -> dict[str, Any]:
    if not _present(doc):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No company sign-in provider is set up")
    return doc


async def _change(
    request: Request,
    principal: Identity,
    coll,
    *,
    op: str,
    details: dict[str, Any],
    new_doc: dict[str, Any],
    wrap_save: Callable[[Callable[[], Awaitable[None]]], Awaitable[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Guarded ``op`` writes the new revision; then the guarded apply. 200 ``{saved, apply}``.
    ``wrap_save(save)`` (delete) runs the save inside its own step and returns completed details;
    if it fails, nothing is saved."""
    done: dict[str, Any] = {}

    async def save() -> None:
        try:
            await _save(coll, new_doc)
        except Exception as exc:  # noqa: BLE001 — any driver error: nothing saved
            logger.warning("identity_broker write failed (%s)", type(exc).__name__)
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_STORE_DOWN) from exc

    async def perform() -> dict[str, Any]:
        if wrap_save is None:
            await save()
        else:
            done.update(await wrap_save(save))
        return new_doc

    started = {"op": op, "alias": new_doc.get("alias"), "revision": new_doc.get("revision"), **details}
    await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action=AUDIT_ACTION,
        started_details=started,
        perform=perform,
        completed_details=lambda _out: dict(done),
    )
    apply = await _run_apply(request, principal, coll)
    return {"saved": True, "apply": apply}


@router.get("/admin/identity/broker")
async def broker_get(principal: Identity = Depends(require_role("superadmin"))):
    """Settings and states from MongoDB only (no Keycloak call). The secret is never returned."""
    _ = principal
    if on_lite():
        return {"lite": True, "available": False, "configured": False, "detail": LITE_DETAIL}
    if sso_off():
        return {"sso_enabled": False, "configured": False, "detail": SSO_OFF_DETAIL}
    return _view(await _load(_collection()))


@router.put("/admin/identity/broker")
async def broker_put(body: BrokerBody, request: Request, principal: Identity = Depends(require_role("superadmin"))):
    coll = _preflight()
    settings = _checked_settings(body)
    alias = settings["alias"]
    doc = await _load(coll)
    if _present(doc) and doc.get("alias") != alias:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="One company sign-in provider in this version: delete the current one first",
        )
    if doc and not _present(doc) and doc.get("alias") != alias:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The previous provider is still being removed: press Apply again first",
        )
    if body.client_secret:
        secret_enc, fingerprint = encrypt_secret(body.client_secret), secret_fingerprint(body.client_secret)
    elif _present(doc) and doc.get("client_secret_enc"):
        secret_enc, fingerprint = doc["client_secret_enc"], str(doc.get("client_secret_fingerprint") or "")
    else:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="client_secret: required")
    stored_settings = {k: v for k, v in settings.items() if k != "alias"}
    new_hash = settings_hash(stored_settings, fingerprint)
    creating = not _present(doc)
    prior = doc or {}
    new_doc = {
        "_id": _doc_id(),
        "alias": alias,
        "present": True,
        # A connection change on a provider that is on switches it off until it is Tested again.
        "enabled": bool(not creating and prior.get("enabled") is True and prior.get("settings_hash") == new_hash),
        "revision": int(prior.get("revision") or 0) + 1,
        "settings": stored_settings,
        "client_secret_enc": secret_enc,
        "client_secret_fingerprint": fingerprint,
        "settings_hash": new_hash,
        "apply": prior.get("apply") or {},
        "updated_at": _now_iso(),
        "updated_by": str(principal.user_id or "")[:128],
    }
    if prior.get("test"):
        new_doc["test"] = prior["test"]
    return await _change(
        request,
        principal,
        coll,
        op="create" if creating else "update",
        details={"client_secret_fingerprint": fingerprint, "secret_changed": bool(body.client_secret)},
        new_doc=new_doc,
    )


@router.post("/admin/identity/broker/test")
async def broker_test(request: Request, principal: Identity = Depends(require_role("superadmin"))):
    """Run the Test in keycloak-init through the host agent. No network call from the sidecar."""
    coll = _preflight()
    doc = _required(await _load(coll))
    revision = int(doc.get("revision") or 0)
    body = {
        "revision": revision,
        "alias": doc["alias"],
        "present": True,
        "enabled": doc.get("enabled") is True,
        "settings": {**(doc.get("settings") or {}), "alias": doc["alias"]},
    }

    async def perform() -> dict[str, Any]:
        result = await _agent(TEST_PATH, body, TEST_TIMEOUT_SECONDS)
        ok = result["ok"] and result["state"] == "tested"
        record = {
            "state": "tested" if ok else "failed",
            "ok": ok,
            "revision": revision,
            "settings_hash": doc.get("settings_hash"),
            "at": _now_iso(),
            "detail": "" if ok else (result.get("detail") or "the Test failed"),
        }
        await coll.update_one({"_id": _doc_id()}, {"$set": {"test": record}})
        return record

    record = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=_tenant(principal),
        action=AUDIT_ACTION,
        started_details={"op": "test", "alias": doc["alias"], "revision": revision},
        perform=perform,
        completed_details=lambda r: {"ok": r["ok"], "result": r["state"]},
    )
    return {k: record[k] for k in ("state", "ok", "revision", "at", "detail")}


@router.post("/admin/identity/broker/enable")
async def broker_enable(request: Request, principal: Identity = Depends(require_role("superadmin"))):
    coll = _preflight()
    doc = _required(await _load(coll))
    if not _test_is_current(doc):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Run the Test first: it must pass for the current connection settings",
        )
    new_doc = {**doc, "enabled": True, "revision": int(doc.get("revision") or 0) + 1, "updated_at": _now_iso()}
    return await _change(request, principal, coll, op="enable", details={}, new_doc=new_doc)


@router.post("/admin/identity/broker/disable")
async def broker_disable(request: Request, principal: Identity = Depends(require_role("superadmin"))):
    """Always allowed; brokered roles stop in the sidecar at once (§4.3), whatever the apply does."""
    coll = _preflight()
    doc = _required(await _load(coll))
    new_doc = {**doc, "enabled": False, "revision": int(doc.get("revision") or 0) + 1, "updated_at": _now_iso()}
    return await _change(request, principal, coll, op="disable", details={}, new_doc=new_doc)


@router.post("/admin/identity/broker/apply")
async def broker_apply(request: Request, principal: Identity = Depends(require_role("superadmin"))):
    """Apply again: the latest revision, in full."""
    coll = _preflight()
    doc = await _load(coll)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No company sign-in provider is set up")
    return {"saved": True, "apply": await _run_apply(request, principal, coll, after_change=False)}


@router.delete("/admin/identity/broker")
async def broker_delete(request: Request, principal: Identity = Depends(require_role("superadmin"))):
    coll = _preflight()
    doc = _required(await _load(coll))
    new_doc = {
        "_id": _doc_id(),
        "alias": doc["alias"],
        "present": False,
        "enabled": False,
        "revision": int(doc.get("revision") or 0) + 1,
        "apply": doc.get("apply") or {},
        "updated_at": _now_iso(),
        "updated_by": str(principal.user_id or "")[:128],
    }

    async def drop_mappings(save) -> dict[str, Any]:
        # §4.1: the provider goes with its mappings (every tenant), first: if they cannot go,
        # nothing is deleted, so re-creating the alias can never revive old rows. The save runs
        # under the role-map write lock (R3d): no mapping write lands between purge and save.
        from .identity.console_role_map import remove_provider_mappings

        try:
            return {"mappings_removed": await remove_provider_mappings(doc["alias"], then=save)}
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001 — Redis down or unreadable: nothing deleted
            logger.warning("console role mappings not removed (%s)", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="The console role mappings could not be removed; nothing was deleted",
            ) from exc

    return await _change(
        request, principal, coll, op="delete", details={}, new_doc=new_doc, wrap_save=drop_mappings
    )
