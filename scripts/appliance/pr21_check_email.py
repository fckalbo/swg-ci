"""ForceCommand-safe: assert PR21 email kind routing + mail_pack honesty."""

from __future__ import annotations

import asyncio
import json
import sys


def check_kinds() -> None:
    from app.correlation.store import (
        EMAIL_HONESTY,
        SOURCE_TABS,
        is_email_event_kind,
        source_tab_for_kind,
    )

    assert is_email_event_kind("email.link"), "email.link kind"
    assert source_tab_for_kind("lab.email_link") == "email", "email tab"
    assert "email" in SOURCE_TABS, SOURCE_TABS
    assert "mail gateway" in EMAIL_HONESTY.lower(), EMAIL_HONESTY
    print("OK: email kind + honesty constant", flush=True)


async def check_mail_pack() -> dict:
    from app.correlation import email_pack

    p = await email_pack.mail_pack_status()
    claims = p.get("claims") or {}
    assert claims.get("mail_gateway") is False, p
    assert claims.get("on_box_mail_server") is False, p
    assert claims.get("crm") is False, p
    assert p.get("honesty"), p
    print("PR21_MAIL_PACK_JSON=" + json.dumps(p), flush=True)
    print(
        "OK: mail_pack status=%s configured=%s" % (p.get("status"), p.get("configured")),
        flush=True,
    )
    return p


def main() -> int:
    check_kinds()
    asyncio.run(check_mail_pack())
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("FAIL:", exc, file=sys.stderr)
        raise
