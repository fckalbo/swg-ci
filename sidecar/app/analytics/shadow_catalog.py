"""Baseline unmanaged SaaS catalog for Shadow IT discovery."""

from __future__ import annotations

from enum import Enum

from ..ai_pack.catalogue import literal_hosts_or_empty


class BaselineRisk(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Static vendor baseline: registrable domain suffix -> qualitative risk tier.
SHADOW_SAAS_BASELINE: dict[str, BaselineRisk] = {
    # Gen-AI / Copilot (PR17 shadow-IT risk score)
    "chatgpt.com": BaselineRisk.HIGH,
    "openai.com": BaselineRisk.HIGH,
    "claude.ai": BaselineRisk.HIGH,
    "gemini.google.com": BaselineRisk.MEDIUM,
    "copilot.microsoft.com": BaselineRisk.MEDIUM,
    "bing.com": BaselineRisk.LOW,
    "dropbox.com": BaselineRisk.HIGH,
    "box.com": BaselineRisk.MEDIUM,
    "sharepoint.com": BaselineRisk.LOW,
    "onedrive.com": BaselineRisk.LOW,
    "drive.google.com": BaselineRisk.LOW,
    "docs.google.com": BaselineRisk.LOW,
    "notion.so": BaselineRisk.MEDIUM,
    "slack.com": BaselineRisk.LOW,
    "teams.microsoft.com": BaselineRisk.LOW,
    "zoom.us": BaselineRisk.LOW,
    "webex.com": BaselineRisk.LOW,
    "figma.com": BaselineRisk.MEDIUM,
    "canva.com": BaselineRisk.MEDIUM,
    "github.com": BaselineRisk.LOW,
    "gitlab.com": BaselineRisk.LOW,
    "bitbucket.org": BaselineRisk.LOW,
    "trello.com": BaselineRisk.MEDIUM,
    "asana.com": BaselineRisk.MEDIUM,
    "monday.com": BaselineRisk.MEDIUM,
    "airtable.com": BaselineRisk.MEDIUM,
    "salesforce.com": BaselineRisk.LOW,
    "hubspot.com": BaselineRisk.LOW,
    "zendesk.com": BaselineRisk.LOW,
    "intercom.io": BaselineRisk.MEDIUM,
    "mailchimp.com": BaselineRisk.MEDIUM,
    "sendgrid.net": BaselineRisk.MEDIUM,
    "twilio.com": BaselineRisk.MEDIUM,
    "stripe.com": BaselineRisk.LOW,
    "paypal.com": BaselineRisk.MEDIUM,
    "wise.com": BaselineRisk.MEDIUM,
    "coinbase.com": BaselineRisk.HIGH,
    "binance.com": BaselineRisk.HIGH,
    "telegram.org": BaselineRisk.HIGH,
    "discord.com": BaselineRisk.MEDIUM,
    "whatsapp.com": BaselineRisk.MEDIUM,
    "signal.org": BaselineRisk.MEDIUM,
    "mega.nz": BaselineRisk.HIGH,
    "wetransfer.com": BaselineRisk.HIGH,
    "mediafire.com": BaselineRisk.HIGH,
    "pastebin.com": BaselineRisk.HIGH,
    "anonfiles.com": BaselineRisk.CRITICAL,
    "temp-mail.org": BaselineRisk.CRITICAL,
}


_BASELINE_SCORE: dict[BaselineRisk, int] = {
    BaselineRisk.LOW: 15,
    BaselineRisk.MEDIUM: 45,
    BaselineRisk.HIGH: 75,
    BaselineRisk.CRITICAL: 95,
}

# PR17c: buyer-facing categories (static catalog — not SaaS API CASB).
SHADOW_CATEGORY: dict[str, str] = {
    "chatgpt.com": "gen_ai",
    "openai.com": "gen_ai",
    "claude.ai": "gen_ai",
    "gemini.google.com": "gen_ai",
    "copilot.microsoft.com": "gen_ai",
    "bing.com": "gen_ai",
    "dropbox.com": "file_share",
    "box.com": "file_share",
    "onedrive.com": "file_share",
    "drive.google.com": "file_share",
    "mega.nz": "file_share",
    "wetransfer.com": "file_share",
    "mediafire.com": "file_share",
    "sharepoint.com": "collab",
    "docs.google.com": "collab",
    "notion.so": "collab",
    "slack.com": "collab",
    "teams.microsoft.com": "collab",
    "figma.com": "collab",
    "canva.com": "collab",
    "trello.com": "collab",
    "asana.com": "collab",
    "monday.com": "collab",
    "airtable.com": "collab",
    "github.com": "dev_tools",
    "gitlab.com": "dev_tools",
    "bitbucket.org": "dev_tools",
    "pastebin.com": "dev_tools",
    "salesforce.com": "crm_saas",
    "hubspot.com": "crm_saas",
    "zendesk.com": "crm_saas",
    "intercom.io": "crm_saas",
    "mailchimp.com": "marketing",
    "sendgrid.net": "marketing",
    "twilio.com": "comms",
    "telegram.org": "comms",
    "discord.com": "comms",
    "whatsapp.com": "comms",
    "signal.org": "comms",
    "zoom.us": "meetings",
    "webex.com": "meetings",
    "stripe.com": "payments",
    "paypal.com": "payments",
    "wise.com": "payments",
    "coinbase.com": "crypto",
    "binance.com": "crypto",
    "anonfiles.com": "anon_share",
    "temp-mail.org": "anon_mail",
}

for _h in literal_hosts_or_empty():
    SHADOW_CATEGORY.setdefault(_h, "gen_ai")

POLICY_TEMPLATES = frozenset(
    {"monitor", "suggest_rbi", "sanction", "accept_risk", "allow", "block"}
)


def lookup_baseline(host: str) -> tuple[str | None, BaselineRisk | None, int]:
    """Return (matched_key, tier, baseline_score) for a hostname."""
    h = (host or "").strip().lower().lstrip(".")
    if not h:
        return None, None, 0
    parts = h.split(".")
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        tier = SHADOW_SAAS_BASELINE.get(candidate)
        if tier is not None:
            return candidate, tier, _BASELINE_SCORE[tier]
    return None, None, 0


def category_for(host: str) -> str:
    matched, _, _ = lookup_baseline(host)
    if matched and matched in SHADOW_CATEGORY:
        return SHADOW_CATEGORY[matched]
    return "unmanaged_saas"


def risk_explanation(*, host: str, tier: BaselineRisk | None, score: int, hits: int, unique_users: int) -> str:
    """Human-readable why this host scored — not a CASB API finding."""
    cat = category_for(host)
    tname = tier.value if tier else "unknown"
    return (
        f"{host} matched static catalog category={cat}, baseline_tier={tname}, "
        f"score={score} from baseline×velocity (hits={hits}, unique_users={unique_users}). "
        "Static domain analysis only — does not connect to SaaS API tenant logs."
    )


def default_policy_template(tier: BaselineRisk | None) -> str:
    if tier in (BaselineRisk.CRITICAL, BaselineRisk.HIGH):
        return "suggest_rbi"
    if tier == BaselineRisk.MEDIUM:
        return "monitor"
    return "sanction"
