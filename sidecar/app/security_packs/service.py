"""Optional Rspamd / url.vet pack status + named-buyer accept (BG-4 / BG-11).

Compose profiles ``mail`` / ``urlvet`` stay OFF the default HA path.
Thin email classify webhook remains the default path. Not on-box mail.
Not a mail gateway. Not Safe Browsing. Not every-risky-browse absolute.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Literal

from .. import config, database
from ..redis_call import redis_call, redis_call_or_none

PackKind = Literal["mail", "urlvet"]

REDIS_MAIL = "swg:packs:mail:accept"
REDIS_URLVET = "swg:packs:urlvet:accept"

HONESTY_MAIL = (
    "Optional Rspamd pack profile — off by default. Named buyer enables explicitly. "
    "Thin classify webhook remains the default path. "
    "Not on-box mail. Not a mail gateway. Not Mailcow. Does not replace a mail server."
)

HONESTY_URLVET = (
    "Optional url.vet pack profile — off by default. Named buyer enables explicitly. "
    "Local intel + attacker feeds remain the default path. "
    "Not Safe Browsing. Not absolute every-risky-browse coverage."
)

CLAIMS_MAIL = {
    "mail_gateway": False,
    "on_box_mail": False,
    "mailcow": False,
    "replaces_mail_server": False,
    "on_browse_absolute": False,
}

CLAIMS_URLVET = {
    "safe_browsing": False,
    "every_risky_browse": False,
    "on_browse_absolute": False,
    "absolute_coverage": False,
}


def _ff(kind: PackKind) -> bool:
    if kind == "mail":
        return bool(getattr(config, "FF_MAIL_PACK", False))
    return bool(getattr(config, "FF_URLVET_PACK", False))


def _redis_key(kind: PackKind) -> str:
    return REDIS_MAIL if kind == "mail" else REDIS_URLVET


def _honesty(kind: PackKind) -> str:
    return HONESTY_MAIL if kind == "mail" else HONESTY_URLVET


def _claims(kind: PackKind) -> dict[str, bool]:
    return dict(CLAIMS_MAIL if kind == "mail" else CLAIMS_URLVET)


async def _read_accept(kind: PackKind) -> dict[str, Any]:
    if database.redis_client is None:
        return {}
    raw = await redis_call_or_none(database.redis_client.get, _redis_key(kind))
    if not raw:
        return {}
    try:
        parsed = json.loads(str(raw))
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


async def status_payload(kind: PackKind) -> dict[str, Any]:
    ff = _ff(kind)
    accepted = await _read_accept(kind)
    accepted_ok = bool(accepted.get("accepted"))
    enabled = bool(ff and accepted_ok)

    if not ff:
        status = "not_configured"
        detail = (
            f"FF_{'MAIL' if kind == 'mail' else 'URLVET'}_PACK is false — pack profile off. "
            "Compose profile stays out of default HA; Community default = off."
        )
    elif not accepted_ok:
        status = "not_configured"
        detail = (
            "Pack flag on but named buyer has not accepted yet. "
            "Use configure pack accept --confirm."
        )
    else:
        status = "enabled"
        detail = (
            "enabled; not on-browse absolute; not replacing mail gateway; not Safe Browsing"
            if kind == "mail"
            else "enabled; not on-browse absolute; not Safe Browsing; not every risky browse"
        )

    out: dict[str, Any] = {
        "pack": kind,
        "status": status,
        "configured": enabled,
        "enabled": enabled,
        "ff_enabled": ff,
        "accepted": accepted_ok,
        "accepted_by": accepted.get("operator"),
        "accepted_at": accepted.get("at"),
        "compose_profile": "mail" if kind == "mail" else "urlvet",
        "default_path": (
            "/api/v1/integrations/email/classify"
            if kind == "mail"
            else "local intel + attacker feeds"
        ),
        "honesty": _honesty(kind),
        "claims": _claims(kind),
        "detail": detail,
        "banner": detail if enabled else status,
    }
    if kind == "mail":
        out["rspamd_url_configured"] = bool(getattr(config, "RSPAMD_PACK_URL", "") or "")
        out["received_classify_hint"] = (
            "Counters remain on thin classify webhook — pack does not steal default path."
        )
    else:
        out["urlvet_url_configured"] = bool(getattr(config, "URLVET_PACK_URL", "") or "")
    return out


async def accept_pack(
    kind: PackKind,
    *,
    operator: str,
    confirm: bool = True,
) -> dict[str, Any]:
    if not confirm:
        raise ValueError("confirm_required")
    if not _ff(kind):
        raise RuntimeError("not_configured")
    if database.redis_client is None:
        raise RuntimeError("redis_unavailable")
    row = {
        "accepted": True,
        "operator": (operator or "operator")[:128],
        "at": datetime.now(timezone.utc).isoformat(),
        "pack": kind,
    }
    await redis_call(
        database.redis_client.set,
        _redis_key(kind),
        json.dumps(row),
    )
    return await status_payload(kind)


async def clear_pack(kind: PackKind, *, operator: str) -> dict[str, Any]:
    _ = operator
    if database.redis_client is not None:
        await redis_call(database.redis_client.delete, _redis_key(kind))
    return await status_payload(kind)
