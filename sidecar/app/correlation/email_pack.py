"""PR21 + PR25: honesty helper for mail pack / external email.link emitter.

Not an on-box mail gateway. Not Rspamd. Not CRM.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from .. import database
from ..admin_email import EMAIL_CONFIG_REDIS_KEY, DEFAULT_EMAIL_CONFIG
from .store import EMAIL_HONESTY

logger = logging.getLogger(__name__)


async def mail_pack_status() -> dict[str, Any]:
    """Return whether an email ingester / external emitter is configured.

    Seeded ``email_refs`` can still join a case when the pack is off —
    that proves the correlator join path. Live journal/SMTP/cloud ingest
    or PR25 external emitter remains ``not_configured`` until operators wire it.
    """
    configured = False
    detail = "Email ingester defaults — no journal/SMTP/cloud pack or external emitter wired."
    source = "none"
    cfg: dict[str, Any] = dict(DEFAULT_EMAIL_CONFIG)
    try:
        if database.redis_client is not None:
            raw = await database.redis_client.get(EMAIL_CONFIG_REDIS_KEY)
            if raw:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    cfg.update(parsed)
    except Exception:
        logger.debug("mail_pack_status redis read failed", exc_info=True)

    journal = str(cfg.get("journal_host") or "").strip()
    smtp_on = bool(cfg.get("smtp_enabled"))
    m365 = str(cfg.get("m365_tenant_id") or "").strip()
    google = str(cfg.get("google_tenant_id") or "").strip()
    if journal or smtp_on or m365 or google:
        configured = True
        source = "mail_pack_knobs"
        detail = (
            "Email pack knobs present (journal/SMTP/cloud) — still not a mail gateway replacement."
        )

    # PR25: external email.link emitter (preferred honesty path for Email tab)
    emitter: dict[str, Any] = {}
    try:
        from ..integrations import email_emitter

        emitter = await email_emitter.status_payload()
        if emitter.get("configured"):
            configured = True
            source = "external_emitter"
            detail = (
                "External email.link emitter accepted — events from your mailer; "
                "not a mail gateway; no on-box mail server."
            )
    except Exception:
        logger.debug("mail_pack_status emitter read failed", exc_info=True)

    return {
        "configured": configured,
        "status": "ready" if configured else "not_configured",
        "detail": detail,
        "source": source,
        "emitter": {
            "status": emitter.get("status"),
            "last_event_at": emitter.get("last_event_at"),
            "event_count": emitter.get("event_count"),
            "event_count_received": emitter.get("event_count_received"),
            "event_count_correlated": emitter.get("event_count_correlated"),
            "source_label": emitter.get("source_label"),
            "configured": emitter.get("configured"),
            "accepted": emitter.get("accepted"),
        }
        if emitter
        else None,
        "honesty": EMAIL_HONESTY,
        "claims": {
            "mail_gateway": False,
            "crm": False,
            "edr": False,
            "on_box_mail_server": False,
            "rspamd": False,
        },
    }
