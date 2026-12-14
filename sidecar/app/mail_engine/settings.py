"""Mail server settings: Mongo `mail_settings`, password encrypted at rest with a per-appliance key."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from .. import database

_COLLECTION = "mail_settings"
_DOC_ID = "smtp"
SECURITY_MODES = ("starttls", "ssl", "none")


def _key_path() -> Path:
    return Path(os.getenv("MAIL_ENGINE_KEY_FILE", "/var/lib/swg/mail-engine/settings.key"))


def _fernet() -> Fernet:
    """Load (or create once) the appliance key. It lives in the engine volume, never in git or the API."""
    path = _key_path()
    if path.is_file():
        return Fernet(path.read_bytes().strip())
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return Fernet(key)


def encrypt(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode() if secret else ""


def decrypt(token: str) -> str:
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        # Key lost or replaced: the admin re-enters the password; never fall back to plaintext.
        return ""


def _env_bootstrap() -> dict[str, Any]:
    """`.env` REPORT_SMTP_* stays the first-boot default until an admin saves settings in the UI."""
    ssl_on = (os.getenv("REPORT_SMTP_SSL") or "").lower() in ("1", "true", "yes")
    starttls = (os.getenv("REPORT_SMTP_STARTTLS") or "true").lower() in ("1", "true", "yes")
    return {
        "host": (os.getenv("REPORT_SMTP_HOST") or "").strip(),
        "port": int(os.getenv("REPORT_SMTP_PORT") or 587),
        "security": "ssl" if ssl_on else ("starttls" if starttls else "none"),
        "username": (os.getenv("REPORT_SMTP_USER") or "").strip(),
        "password": os.getenv("REPORT_SMTP_PASSWORD") or "",
        "from_addr": (os.getenv("REPORT_SMTP_FROM") or "").strip(),
        "source": "env",
    }


def _coll():
    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database[_COLLECTION]


async def load() -> dict[str, Any]:
    """Effective settings including the clear password (engine-internal use only)."""
    coll = _coll()
    doc = await coll.find_one({"_id": _DOC_ID}) if coll is not None else None
    if not doc:
        return _env_bootstrap()
    return {
        "host": doc.get("host", ""),
        "port": int(doc.get("port") or 587),
        "security": doc.get("security") if doc.get("security") in SECURITY_MODES else "starttls",
        "username": doc.get("username", ""),
        "password": decrypt(doc.get("password_enc", "")),
        "from_addr": doc.get("from_addr", ""),
        "source": "admin",
        "updated_at": doc.get("updated_at"),
        "updated_by": doc.get("updated_by", ""),
    }


def public_view(s: dict[str, Any]) -> dict[str, Any]:
    """What the API may show: never the password, only whether one is set."""
    out = {k: v for k, v in s.items() if k != "password"}
    out["password_set"] = bool(s.get("password"))
    out["configured"] = bool(s.get("host") and s.get("from_addr"))
    if isinstance(out.get("updated_at"), datetime):
        out["updated_at"] = out["updated_at"].isoformat()
    return out


def validate(body: dict[str, Any]) -> dict[str, Any]:
    host = str(body.get("host") or "").strip()
    if host and (len(host) > 253 or any(c in host for c in " /\\@")):
        raise ValueError("host must be a hostname or IP address")
    try:
        raw_port = body.get("port")
        port = 587 if raw_port in (None, "") else int(raw_port)
    except (TypeError, ValueError) as exc:
        raise ValueError("port must be a number") from exc
    if not 1 <= port <= 65535:
        raise ValueError("port must be 1-65535")
    security = str(body.get("security") or "starttls")
    if security not in SECURITY_MODES:
        raise ValueError("security must be starttls, ssl or none")
    from_addr = str(body.get("from_addr") or "").strip()
    if from_addr and ("@" not in from_addr or len(from_addr) > 254 or any(c in from_addr for c in " \r\n,;")):
        raise ValueError("from address is not a valid email address")
    username = str(body.get("username") or "").strip()
    if len(username) > 254 or any(c in username for c in "\r\n"):
        raise ValueError("username is not valid")
    return {"host": host, "port": port, "security": security, "username": username, "from_addr": from_addr}


async def save(body: dict[str, Any], *, actor: str) -> dict[str, Any]:
    clean = validate(body)
    coll = _coll()
    if coll is None:
        raise RuntimeError("Mongo unavailable: settings not saved")
    update: dict[str, Any] = {**clean, "updated_at": datetime.now(UTC), "updated_by": actor}
    # Password is write-only: omitted / null keeps the stored one, "" clears it.
    if body.get("password") is not None:
        update["password_enc"] = encrypt(str(body["password"]))
    elif not await coll.find_one({"_id": _DOC_ID}, {"_id": 1}):
        update["password_enc"] = encrypt(_env_bootstrap()["password"])
    await coll.update_one({"_id": _DOC_ID}, {"$set": update}, upsert=True)
    return public_view(await load())
