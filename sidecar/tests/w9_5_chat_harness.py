"""W9-5 test helpers: fixture channel links, an in-memory channel store and an Apprise recorder.

Every fixture secret carries ``CANARY`` so a test can assert it never reaches a response, a log, an
audit row or an error. The hosts are documentation names; nothing here opens a socket.
"""

from __future__ import annotations

import copy
from typing import Any

CANARY = "W95CANARY"

SLACK_HOOK = f"https://hooks.slack.com/services/T0W95FIX/B0W95FIX/{CANARY}slackslackslack0"
GCHAT_HOOK = f"https://chat.googleapis.com/v1/spaces/AAAAW95fix/messages?key={CANARY}gkey&token={CANARY}gtoken"
TEAMS_HOST = "prod-01.westeurope.logic.azure.com"
TEAMS_HOOK = (
    f"https://{TEAMS_HOST}:443/workflows/0a1b2c3d4e/triggers/manual/paths/invoke"
    f"?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig={CANARY}sig"
)
TG_TOKEN = f"123456789:{CANARY}telegramtelegramtelegram0"
TG_CHAT = "-1001234567890"
PD_KEY = f"{CANARY}pagerdutyroutingkey0000"
WEBHOOK_HOST = "hooks.example.test"
WEBHOOK = f"https://{WEBHOOK_HOST}/w95/{CANARY}hook"

# Apprise forms of the same links (what the server stores).
SLACK_URL = f"slack://T0W95FIX/B0W95FIX/{CANARY}slackslackslack0"
GCHAT_URL = f"gchat://AAAAW95fix/{CANARY}gkey/{CANARY}gtoken"
TG_URL = f"tgram://{TG_TOKEN}/{TG_CHAT}"
# PagerDuty is not a console channel (CTO Q2: Alertmanager sends it). An older build stored this form.
PD_URL = f"pagerduty://{PD_KEY}@{PD_KEY}/amastan/alert?region=eu"
WEBHOOK_URL = f"jsons://{WEBHOOK_HOST}/w95/{CANARY}hook"
TEAMS_URL = f"workflows://{TEAMS_HOST}:443/0a1b2c3d4e/{CANARY}sig"

# One form body per channel type (POST /v1/chat and POST /admin/mail/chat).
FORMS: dict[str, dict[str, Any]] = {
    "teams": {"type": "teams", "webhook_url": TEAMS_HOOK},
    "telegram": {"type": "telegram", "bot_token": TG_TOKEN, "chat_id": TG_CHAT},
    "google_chat": {"type": "google_chat", "webhook_url": GCHAT_HOOK},
    "slack": {"type": "slack", "webhook_url": SLACK_HOOK},
    "webhook": {"type": "webhook", "url": WEBHOOK},
}

PD_FORM: dict[str, Any] = {"type": "pagerduty", "routing_key": PD_KEY, "region": "eu"}

# Public addresses for the admin-given hosts (no DNS in tests).
PUBLIC_DNS = {TEAMS_HOST: ["52.0.0.10"], WEBHOOK_HOST: ["203.0.113.20"]}


def fake_resolver(table: dict[str, list[str]] | None = None):
    table = dict(PUBLIC_DNS if table is None else table)

    async def _resolve_all(host: str, _port: int) -> list[str]:
        if host in table:
            return list(table[host])
        try:
            import ipaddress

            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            raise OSError(f"fixture resolver: no answer for {host}") from None

    return _resolve_all


class FakeChatColl:
    """Just enough of a Motor collection for ``mail_settings`` (``$set`` with dotted keys, upsert)."""

    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    async def find_one(self, flt: dict, *_a: Any, **_k: Any) -> dict | None:
        doc = self.docs.get(flt.get("_id"))
        return copy.deepcopy(doc) if doc is not None else None

    async def update_one(self, flt: dict, upd: dict, upsert: bool = False, **_k: Any) -> None:
        key = flt["_id"]
        if key not in self.docs:
            if not upsert:
                return
            self.docs[key] = {"_id": key}
        doc = self.docs[key]
        for path, value in (upd.get("$set") or {}).items():
            node = doc
            parts = path.split(".")
            for p in parts[:-1]:
                node = node.setdefault(p, {})
            node[parts[-1]] = copy.deepcopy(value)


class AppriseRecorder:
    """Stands in for ``apprise.Apprise``: records each notify with the links added before it."""

    posts: list[dict[str, Any]] = []
    answer: bool = True

    def __init__(self, *_a: Any, **_k: Any) -> None:
        self.urls: list[str] = []

    def add(self, url: Any, *_a: Any, **_k: Any) -> bool:
        self.urls.append(url if isinstance(url, str) else url.url(privacy=False))
        return True

    def notify(self, body: str = "", title: str = "", notify_type: Any = "info", **_kw: Any) -> bool:
        AppriseRecorder.posts.append(
            {"urls": list(self.urls), "title": title, "body": body, "notify_type": str(getattr(notify_type, "value", notify_type))}
        )
        return AppriseRecorder.answer


def install_recorder(monkeypatch) -> list[dict[str, Any]]:
    import apprise

    AppriseRecorder.posts = []
    AppriseRecorder.answer = True
    monkeypatch.setattr(apprise, "Apprise", AppriseRecorder)
    return AppriseRecorder.posts
