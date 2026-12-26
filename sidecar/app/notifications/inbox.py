"""Notification inbox (founder pack doc 13 §2 / plan S6 → P6b).

One Mongo row per problem, de-duplicated by key, with a life cycle the admin can act on:
open → acknowledged → resolved (and back to open if it fires again after being resolved).

Sources:
- sidecar catalog events (``NotificationService.publish``): active=True opens, active=False resolves;
- Alertmanager firing alerts (synced from its API, at most every SYNC_MIN_SECONDS);
- licence state (grace, expired, seats near the limit), computed on the same sync.

Every row carries a plain-language title and "what to do" line for the admin.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any, Iterable

import httpx

from .. import database
from .preferences import category_for

logger = logging.getLogger(__name__)

_COLLECTION = "notifications_inbox"
SYNC_MIN_SECONDS = 30
_last_sync = 0.0


def _parse_starts_at(raw: Any) -> datetime | None:
    """Alertmanager ``startsAt`` (RFC3339) → aware UTC datetime, or None if unusable."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo is not None else raw.replace(tzinfo=UTC)
    text = str(raw).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)

OPEN, ACKED, RESOLVED = "open", "acknowledged", "resolved"

# P1 / P2 guidance (doc 13 §2). Unknown alerts still appear, with Alertmanager's own summary.
GUIDANCE: dict[str, tuple[str, str]] = {
    "HostDiskSpaceCritical": (
        "Appliance disk almost full",
        "Free space now on the disk the alert names. /var/log holds the logs: new lines are lost when it is full. /var/lib/docker holds the databases, monitoring and container logs: they stop saving. / holds the settings and certificates. Remove old exports, images or log archives; keep /var/log/audit and /var/log/ai-swg (sign-in and admin evidence). /boot holds the system kernels: remove old kernels.",
    ),
    "HostDiskSpaceLow": ("Appliance disk above 85 %", "Plan a clean-up or a bigger disk before it reaches 93 %, where the critical alert comes. On /boot (the system kernels), remove old kernels."),
    "HostDiskWillFillIn6h": ("Disk will be full within 6 hours", "Find what is writing (logs, evidence, backups) and free space."),
    "MongoReplicaSetNoPrimary": ("Database has no primary", "Check the mongo-rs containers and disk; the product cannot save state."),
    "MongoReplicaSetMemberDown": ("A database member is down", "Check the mongo-rs container logs and disk space."),
    "NoHealthySidecar": ("Protection is down", "No classify sidecar is healthy: browsing may be blocked. Check System › Service status and the container logs."),
    "SidecarDown": ("A protection worker is down", "Check the sidecar container; the others carry the load meanwhile."),
    "EnvoyDown": (
        "Proxy (Envoy) restarted or is down",
        "Users may not be able to browse. Check System › Service status and the envoy container logs; a memory kill shows in the kernel log as a cgroup OOM.",
    ),
    "EnvoyRestarted": (
        "Proxy (Envoy) just restarted",
        "Users may have seen brief 503s. Check System › Service status and the envoy container logs; a memory kill shows in the kernel log as a cgroup OOM.",
    ),
    "EdgePolicyChangeLag": (
        "A block or allow change has not reached the proxy yet",
        "Browsing may still follow the previous allow/block lists. Check Redis and the sidecar edge-policy rebuild logs; the change should land within about a minute once the cache is healthy.",
    ),
    "SyntheticGatewayDown": ("Proxy gateway is not answering", "Check HAProxy / Envoy on the data network; users cannot browse."),
    # W6F LABA-05: the sidecar's own internet check (upstream_probe, alert-rules.yml group swg-internet).
    "InternetUnreachable": (
        "The appliance cannot reach the internet",
        "Employees cannot open websites; they see a \"cannot be reached\" page. This is the internet line or the router, not the appliance's filtering. Check the internet line, the router and the appliance's default gateway. If websites do open, a firewall may block the check's addresses: a superadmin can change them on System › Network › Roles and links, under Internet check. Service status shows since when.",
    ),
    "InternetDnsNotAnswering": (
        "The appliance's DNS servers are not answering",
        "The internet line works, but websites cannot be found by name. Check the DNS servers set in Setup and that they are running.",
    ),
    "InternetCheckNotRunning": (
        "The internet check is not running",
        "A cut internet line would not be reported. Check the sidecar log for \"upstream probe\" and the SWG_UPSTREAM_PROBE_* settings.",
    ),
    "HighTritonTimeoutRate": ("AI checks are degraded", "Unknown sites follow each tenant's fail-open / fail-closed setting until Triton recovers."),
    "CircuitBreakerOpen": ("Database cache circuit open", "Redis is failing; degraded verdicts apply. Check the redis containers."),
    "CertificateExpiryCritical": ("TLS certificate about to expire", "Renew now: System › Certificates."),
    "CertificateExpiryWarning": ("TLS certificate expiring soon", "Plan a renewal: System › Certificates."),
    # W6R-CERT: one row per certificate while its renewal keeps failing (replaces CertRotationFailed).
    "CertRenewalFailing": (
        "A certificate did not renew",
        "The appliance could not renew one of its own certificates (HTTPS inspection or console; the alert names which). It retries every 30 minutes and this stays until a renewal works; left alone the certificate expires within about a week. Open System › Certificates and the cert-rotator logs.",
    ),
    "CertRotatorDown": (
        "Certificate manager is not running",
        "The appliance's certificate manager (cert-rotator) has not reported for 35 minutes: certificates are not renewed and their expiry is not watched. Check the cert-rotator container on System › Service status and its logs; restart the appliance's services if it stays down.",
    ),
    "DeviceControlPlaneCertificateExpiryWarning": (
        "Windows PC connection certificate is running out",
        "Enrolled Windows PCs reach the appliance over this certificate (data address, port 8443). Less than 30 % of its life is left and it is not renewed while the appliance runs. Restart the appliance: its start re-issues the certificate from the same CA.",
    ),
    "DeviceControlPlaneCertificateExpiryCritical": (
        "Windows PC connection certificate about to expire",
        "When it expires, enrolled Windows PCs lose their connection to the appliance. Restart the appliance: its start re-issues the certificate from the same CA.",
    ),
    "DeviceControlPlaneCertificateUnreadable": (
        "Windows PC connection certificate cannot be checked",
        "The certificate manager cannot read the port 8443 certificate, so its expiry is not watched. Restart the appliance: its start re-issues the certificate from the same CA. A missing or damaged file is re-created and the file is given back to the certificate manager; contact Amastan support if this stays.",
    ),
    "InspectionCertificateUnreadable": ("TLS inspection certificate missing or unreadable", "HTTPS inspection cannot renew it. Open System › Certificates (issue a new gateway certificate) and check the cert-rotator logs."),
    "RbiHopUnreachable": ("Remote browser unavailable", ""),  # what to do: _RBI_HOP_WHAT_TO_DO at the end of the file
    "BlockyDown": ("DNS blocking is down", "DNS blocking is on but Blocky is not answering. Check the blocky container."),
    "ClamAVDown": ("File scanning is down", "Downloads are not being scanned (fail-open). Check the clamav container."),
    "alert.delivery_failing": ("Notification emails are failing", "Check System › Settings › Email (server, password) and the Recent emails list. Alerts still show here."),
    # W6F LABA-08: each channel names itself (a failing chat channel is not "emails are failing").
    "alert.chat_failing": ("Chat alerts are failing", "Check the Chat channels (webhook) section on System › Alerts › Where they go (the channel address, or whether the chat service is up) and use Send test message. Alerts still show here and go out by email."),
    "alert.snmp_failing": ("SNMP traps are failing", "Check the SNMP traps section on System › Alerts › Where they go (trap receiver address and port) and use Send test trap. Alerts still show here and go out by email."),
    "alert.dispatch_crashing": (
        "Alert sending is failing",
        "The notification dispatcher is crashing repeatedly. Check sidecar logs for the exception; alerts still show here.",
    ),
    "mail.sync_failed": ("Microsoft 365 mailbox sync failing", "Check the Microsoft 365 mailboxes section on System › Settings › Email (app secret expiry, Mail.Read consent, mailbox addresses). Links in new mail are not checked until it works."),
    "SwgNotifyEmailDrill": ("Notification email drill", "Test from verify-notification-email.sh (QA SWG-OBS-07). Clears on its own."),
    "SwgAlertDeliveryDrill": ("Alert delivery drill", "Test alert from verify-alert-delivery.sh. Safe to acknowledge."),
    "dataplane.envoy_not_ready": ("Proxy (Envoy) not ready", "Users may not be able to browse. Check System › Service status and the envoy containers."),
    "cert.leaf_critical": ("TLS certificate about to expire", "Renew now: System › Certificates."),
    "cert.leaf_expiring": ("TLS certificate expiring soon", "Plan a renewal: System › Certificates."),
    "cert.leaf_unreadable": ("TLS inspection certificate missing or unreadable", "HTTPS inspection cannot renew it. Open System › Certificates (issue a new gateway certificate) and check the cert-rotator logs."),
    "identity.ldap_unreachable": ("Directory (AD / LDAP) unreachable", "Group-based access uses the last good copy. Check the bind account and network."),
    "identity.kerberos_unhealthy": (
        "Windows login (Kerberos) not working",
        "Upload the IdP keytab, configure SPNEGO, and complete a Negotiate probe. Password sign-in still works when SSO is on.",
    ),
    "identity.sync_failed": ("Directory sync failed", "Access rules may be out of date. Check People & devices › Directory."),
    "identity.directory_drift": ("Directory changed since last sync", "Review the change and run a sync (People & devices › Directory)."),
    "identity.groups_kept_previous": ("Directory groups not updated", "The summary says whether group rules use the previous group list or no list yet. Check the bind account's read access to the groups, then run a sync (People & devices › Directory)."),
    "identity.groups_stale": ("Directory groups out of date", "Some groups were not read for longer than the limit, so their allow rules are off; their block rules still apply. Check the bind account's read access to the groups, then run a sync (People & devices › Directory)."),
    "identity.group_index_not_loaded": ("Directory group index not loaded", "The appliance could not build the group index from the saved directory import. Group rules use the last good index if there is one (its block rules apply, its allow rules stop after the stale limit); without one, no group rule matches anyone. Check the database on Service status, then run a sync (People & devices › Directory)."),
    "identity.directory_over_envelope": ("Directory too large for this appliance", "The directory is above what this appliance supports (10,000 people, 2,000 groups, 500,000 memberships). Group rules keep the last good copy: their block rules still apply, their allow rules stop after the stale limit. Import fewer OUs or groups, then run a sync (People & devices › Directory)."),
    "identity.sync_held": ("Directory sync held for review", "An automatic sync would remove many users at once (wrong OU or broken bind account?). Check, then press Sync now to apply."),
    "rbi.unavailable": ("Remote browser unavailable", ""),  # what to do: _RBI_HOP_WHAT_TO_DO at the end of the file
    "endpoint.unreachable": ("PCs not reporting", "Check those Windows or Linux PCs are on and on the network (Endpoints)."),
    "system.selftest_failed": (
        "Appliance self-test failed",
        "Open System › Service status, choose Run now under Self-test, review FAIL lines, and fix before go-live (or run from console: amastan selftest).",
    ),
    "network.management_link_down": (
        "Management network link is down",
        "Check the management NIC cable and switch port. The admin console may be unreachable from the LAN.",
    ),
    "network.data_link_down": (
        "Data network link is down",
        "Check the data NIC cable and switch port. Users may lose web access through the gateway.",
    ),
    "network.management_link_up": (
        "Management network link is up",
        "The management NIC link recovered.",
    ),
    "network.data_link_up": (
        "Data network link is up",
        "The data NIC link recovered.",
    ),
    "ai.guard_down": ("AI guard is not answering", "AI tools are not being checked as set. Open the Proof page for the AI guard rows and check the AI guard container."),
    "ai.isolation_failed": ("AI guard is not isolated", "The AI guard could reach something it must not. Open the Proof page for the failed check and fix the network before relying on it."),
    "ai.drill_failed": ("AI leak drill failed", "A test prompt got through or a route could not be checked. Open the Proof page, read the last drill, and review the AI rules page."),
    "ai.policy_stale": ("AI guard is not on the current rules", "The AI guard runs an older policy or none from the appliance. Check the AI guard on the Proof page; save the AI rules page again if it stays."),
    "ai.chain_failed": ("AI event record has a problem", "AI events are not being recorded, or the record failed its check. Open the Proof page and keep the record until it is looked at."),
    "ai.keywords_ready": ("A keyword rule has been in preview for over 7 days", "Review its matches on the AI rules page, then switch it on or remove it."),
    "licence.grace": ("Licence expired, in grace period", "Renew before grace ends, or paid add-ons pause and seats drop to 25."),
    "licence.expired": ("Licence expired", "Community limits apply (25 seats, add-ons paused). Paste a renewed licence in System › Settings › Licence and billing."),
    "licence.invalid": ("Licence not valid on this appliance", "Check System › Settings › Licence and billing (wrong appliance, tampered or unknown key)."),
    "licence.seats_full": ("All licence seats used", "New enrolments are refused. Add seats or free some."),
    "licence.seats_high": ("Licence seats above 90 %", "Plan more seats before enrolments are refused."),
    "licence.expiring": ("Licence expires within 30 days", "Ask Amastan for the renewal token."),
    # W6F LABA-12: a clock behind the licence clock is not a bad licence. Round 3: no copy of the licence
    # clock can be read (fail closed), and every superadmin reset is announced (who, path, time, reason).
    "licence.clock_behind": ("The appliance clock went back", "Nothing was switched off. Licence time never runs backwards, so the licence ends early by the time the clock went back (the summary says how much). Check the time settings (NTP) and who can change them. If time sync only corrected a clock that had run ahead, a superadmin can give the time back on System › Settings › Licence and billing with Reset licence clock (or swg-admin license clock-reset). The reset is kept in Admin changes."),
    "licence.unverified": ("Licence cannot be verified right now", "No copy of the licence clock can be read (licence store, licence folder, database), so licensed features are off. Check System › Service status: the database and the licence store must be running. If every copy was wiped, a superadmin can start the licence clock again from the appliance command line: swg-admin license clock-reset. That is kept in Admin changes and announced here."),
    "licence.clock_reset": ("Licence clock reset by a superadmin", "Licence time was given back (the summary says who, how, how much and why). Check that this was expected: a reset after someone set the clock back would stretch the licence. Admin changes keeps the record."),
    "auth.totp_enrolled": (
        "Second-step authenticator enrolled",
        "Confirm this enrolment was expected. If not, reset that account's second step and its password.",
    ),
    # W2-J surfaces for audit trail / cert folder / intranet (plain remedy text).
    "audit.trail_empty": (
        "Admin Changes trail is empty",
        "No admin action has been recorded yet. Nothing to do.",
    ),
    "audit.trail_unsigned": (
        "Admin Changes trail is not signed",
        "This appliance has no usable signing key. Restart the appliance: on start it adds a missing signing key by itself. A key that is set but shorter than 32 characters is kept by a restart. Setup makes a long key, so a short one means the stack .env was edited by hand: in a dev or lab checkout, put a key of at least 32 characters there and restart; on an appliance, contact Amastan support.",
    ),
    "audit.trail_key_missing": (
        "Admin Changes trail signing key is missing",
        "Rows signed with the original key cannot be checked until that key is back in the stack .env. In a dev or lab checkout, put it back there and restart; on an appliance, contact Amastan support. A restart adds a new key, and rows signed with the old one then stay unverifiable.",
    ),
    "audit.trail_intact": (
        "Admin Changes trail looks intact",
        "No action needed.",
    ),
    "audit.trail_head_lagging": (
        "Admin Changes trail head is catching up",
        "The appliance is repairing the trail after a crash. Wait a minute and refresh System › Service status; contact support if it stays.",
    ),
    "audit.trail_tampered": (
        "Admin Changes trail failed its check",
        "Do not ignore this. Export a support bundle and contact Amastan with the banner text from System › Service status.",
    ),
    "audit.trail_other_key": (
        "Admin Changes trail rows were signed with another key",
        "This appliance's key is not the one that signed the trail. Rows signed with the original key cannot be checked until it is back in the stack .env: in a dev or lab checkout, put it back there and restart; on an appliance, contact Amastan support.",
    ),
    "audit.trail_incomplete": (
        "Admin Changes trail has incomplete entries",
        "An admin action finished but its trail row did not. On System › Service status, a superadmin reviews the unfinished changes and confirms \"I have reviewed these changes\"; the acknowledgement is written to the signed trail under their name and clears the warning.",
    ),
    "cert.envoy_incomplete": (
        "Envoy certificate folder is incomplete",
        "The proxy certificate copy was pruned or never finished. Re-run certificate prepare / rotation, then check System › Certificates.",
    ),
    "network.intranet_not_applied": (
        "A saved intranet range was not applied",
        "It overlaps an appliance network. Change or remove that range under Network, then save again.",
    ),
    "settings.unknown_module": (
        "Unknown module name in the appliance settings",
        "A module name in the appliance settings is not recognised. Fix the module list, then check System › Service status again.",
    ),
    "settings.appeal_base_unusable": (
        "Block page appeals cannot reach the appliance",
        "The appeal address in the appliance settings is not one a staff PC reaches through the proxy, so \"Submit appeal\" on the block page and \"Continue anyway\" on the warning page do nothing. Remove APPEAL_BASE_URL from the appliance settings (the data address is then used), or set it to http:// or https://, a gateway name and, if needed, a port, with nothing after it: not a loopback address, not the management address, not an IPv6 address, no path. Then restart the appliance's services.",
    ),
    "security.password_list_missing": (
        "Password checks cannot run: the common-password list is missing",
        "Every console password set or change is refused until the list is back; sign-in and browsing keep working. The list ships inside the sidecar image (app/data/common_passwords.txt): reinstall or roll back the sidecar image, then check System › Service status again.",
    ),
    # W8 bell (review R1): counts only; the linked page has the detail behind its own role and licence gates (R2).
    "dlp.files_flagged": (
        "Files flagged as a possible data leak",
        "Open Data leaks to see which files, who sent them and where. Data leak protection flags and alerts: it does not stop the upload.",
    ),
    "agent.not_checked_in": (
        "PCs have not checked in",
        "Open Computers and sort by last check-in. The PC may be off or away from the network, or its agent stopped: repair or re-enrol it from there.",
    ),
    "security.lookalike_blocked": (
        "Look-alike sites blocked",
        "Someone opened a site that imitates a known brand (a digit in place of a letter, for example) and it was blocked. Open Activity and look at the blocked sites: a phishing message may be going round.",
    ),
    # W6F-LABA-ALERTS (Lab A): outages that raised nothing (alert-rules-w6f-outage.yml).
    "MongoDBDown": (
        "Database not answering",
        "Changes cannot be saved and this list is not updated while the database is down; chat channels, if set up, were told directly. Check System › Service status and the database containers (mongo-rs); free disk space if /var/lib/docker is full.",
    ),
    "KeycloakDown": (
        "Single sign-on not answering",
        "People who sign in through single sign-on cannot sign in; local appliance accounts still can. Check System › Service status and the keycloak container.",
    ),
    "ApplianceRestarted": (
        "Appliance restarted",
        "It started again less than 30 minutes ago (power loss, reboot or crash). Check on System › Service status that every service came back; if nobody restarted it, check its power and the host it runs on.",
    ),
    "ApplianceClockSetBack": (
        "Appliance clock was set back",
        "Alerts that compare readings over time (restarts, error and block rates) are held until the readings taken before the change are 10 minutes old. Alerts on what is down or full now still work. Check the clock source on System › Service status.",
    ),
    "MonitoringNotRecording": (
        "Monitoring is not recording",
        "No reading has been stored for several minutes, so alerts that need fresh readings cannot fire. Check the clock and the disks on System › Service status, then the prometheus container.",
    ),
}

# W8 review R3: these catalog events say that something is fine again. They are events, not problems: they go to
# the alert channels and the log, never into the inbox (an old open row is resolved when the event comes again).
EVENT_ONLY_NAMES = frozenset({"network.management_link_up", "network.data_link_up"})

# W2-G verify_chain_report status → inbox guidance name.
_AUDIT_STATUS_GUIDANCE = {
    "empty": "audit.trail_empty",
    "unsigned": "audit.trail_unsigned",
    "key_missing": "audit.trail_key_missing",
    "intact": "audit.trail_intact",
    "head_lagging": "audit.trail_head_lagging",
    "tampered": "audit.trail_tampered",
    "other_key": "audit.trail_other_key",
    "incomplete": "audit.trail_incomplete",
}

# Statuses that raise the Health banner (W2-G truth table).
_AUDIT_BANNER_STATUSES = frozenset(
    {"unsigned", "key_missing", "head_lagging", "tampered", "other_key", "incomplete"}
)
# W6-R (founder ruling 2026-12-20, L3141): without a usable signing key nobody can prove the admin
# trail was not edited, so unsigned and key_missing are as critical as a failed check.
_AUDIT_CRITICAL_STATUSES = frozenset({"unsigned", "key_missing", "tampered"})

# Alertmanager alertname → module id (edition filter). Explicit label wins.
_ALERT_MODULE = {
    "ClamAVDown": "filescan",
    "ScanFailOpenSurge": "filescan",
    "HighTritonTimeoutRate": "ai-edge",
    "CircuitBreakerOpen": None,  # Redis — always relevant
}


def guidance(name: str, fallback_title: str = "") -> tuple[str, str]:
    title, todo = GUIDANCE.get(name, ("", ""))
    return title or fallback_title or name, todo


# W9 Goblin hold bell (RULINGS (CTO) W9 GOBLIN HOLD DESIGN NOTE): the rows that say the remote browser does
# not answer (the hop alert, the catalog event) name a Goblin hold amastan-stack-up recorded, as a hold that
# was recorded, then its steps; never as the cause now. Without a valid hold file, today's text.
_GOBLIN_HOLD_ROWS = frozenset({"RbiHopUnreachable", "rbi.unavailable"})
# FINDING W9-HOLD-STEPS-NO-SHELL / RULING 1: the customer steps first; the commands only after the support label.
GOBLIN_HOLD_TODO = (
    "Sites set to 'open safely' cannot open. A hold was recorded at {since} when the appliance started its "
    "services. To fix: {admin_steps}. {support_label}{support_steps}"
)


def _goblin_hold_todo(name: str, todo: str) -> str:
    if name not in _GOBLIN_HOLD_ROWS:
        return todo
    from ..rbi.goblin_hold import own_stop_failed, read_goblin_hold
    from .catalog import GOBLIN_HOLD_SUPPORT_LABEL, RBI_UNAVAILABLE_HOLD_STOP_FAILED_SUMMARY

    hold = read_goblin_hold()
    if hold is None:
        return todo
    # RULING (CTO) W9 HOLD-BELL OWN_STOP: the old Goblin may still run.
    template = RBI_UNAVAILABLE_HOLD_STOP_FAILED_SUMMARY if own_stop_failed(hold) else GOBLIN_HOLD_TODO
    return template.format(
        since=hold["since"],
        admin_steps=hold["admin_steps"],
        support_label=GOBLIN_HOLD_SUPPORT_LABEL,
        support_steps=hold["support_steps"],
    )


def audit_trail_guidance(status: str) -> tuple[str, str]:
    """Plain title + what-to-do for a verify_chain_report status name."""
    key = _AUDIT_STATUS_GUIDANCE.get(status)
    if not key:
        return (
            f"Admin Changes trail status: {status}",
            "Open System › Service status and follow the banner, or contact Amastan support.",
        )
    return guidance(key)


def audit_trail_raises_banner(status: str) -> bool:
    return status in _AUDIT_BANNER_STATUSES


def alert_module_id(name: str, labels: dict | None = None) -> str | None:
    """Module id that must be present for this alert to matter; None = always relevant."""
    labels = labels or {}
    raw = labels.get("module")
    if raw:
        return str(raw).strip() or None
    if name in _ALERT_MODULE:
        return _ALERT_MODULE[name]
    return None


def _module_present(mod_id: str | None) -> bool:
    if not mod_id:
        return True
    try:
        from ..modules import module_enabled

        return bool(module_enabled(mod_id))
    except Exception:
        logger.warning("inbox: module_enabled(%s) failed; treating as present", mod_id, exc_info=True)
        return True


async def upsert_firing_if_module(
    key: str,
    *,
    source: str,
    name: str,
    severity: str,
    summary: str = "",
    labels: dict | None = None,
    first_seen: datetime | None = None,
) -> None:
    """Like upsert_firing, but skip (and resolve) alerts for modules not in this edition."""
    mod = alert_module_id(name, labels)
    if not _module_present(mod):
        await resolve(key)
        return
    await upsert_firing(
        key,
        source=source,
        name=name,
        severity=severity,
        summary=summary,
        labels=labels,
        first_seen=first_seen,
    )


def _coll():
    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database[_COLLECTION]


def _now() -> datetime:
    return datetime.now(UTC)


async def upsert_firing(
    key: str,
    *,
    source: str,
    name: str,
    severity: str,
    summary: str = "",
    labels: dict | None = None,
    first_seen: datetime | None = None,
    link: str | None = None,
) -> None:
    """Record that a problem is (still) happening. Resolved rows reopen; acknowledged stay acknowledged.

    ``first_seen`` (Alertmanager ``startsAt`` when known) is stored only on insert so a later
    resolve or sync never collapses the outage-window timestamp to wall-clock recovery time.
    """
    coll = _coll()
    if coll is None:
        return
    title, todo = guidance(name, summary)
    todo = _goblin_hold_todo(name, todo)
    now = _now()
    seen = first_seen or now
    existing = await coll.find_one({"_id": key}, {"state": 1})
    reopened = existing is not None and existing.get("state") == RESOLVED
    state = OPEN if existing is None or reopened else existing["state"]
    update: dict[str, Any] = {
        "$set": {
            "source": source, "name": name, "severity": severity, "title": title,
            "summary": summary or title, "what_to_do": todo, "labels": labels or {},
            "state": state, "last_seen": now, "category": category_for(name, severity),
        },
    }
    if link:
        update["$set"]["link"] = link  # console route of the page with the detail (W8 bell "Go to fix")
    # count = how many times the problem started (first time + each reopen), not sync ticks.
    # (Mongo refuses one field in both $setOnInsert and $inc, so they are never combined.)
    if existing is None:
        update["$setOnInsert"] = {"first_seen": seen, "count": 1, "opened_at": seen}
    if reopened:
        update["$inc"] = {"count": 1}
        update["$set"]["opened_at"] = first_seen or now
        update["$unset"] = {
            "resolved_at": "",
            "acked_by": "",
            "acked_at": "",
            "close_reason": "",
            "closed_by": "",
            "closed_at": "",
        }
    await coll.update_one({"_id": key}, update, upsert=True)


async def resolve(key: str) -> None:
    """Mark a problem cleared by the system (no admin reason — "cleared by itself")."""
    coll = _coll()
    if coll is None:
        return
    await coll.update_one(
        {"_id": key, "state": {"$ne": RESOLVED}},
        {
            "$set": {"state": RESOLVED, "resolved_at": _now()},
            "$unset": {"close_reason": "", "closed_by": "", "closed_at": ""},
        },
    )


async def acknowledge(key: str, *, user_id: str) -> bool:
    coll = _coll()
    if coll is None:
        return False
    res = await coll.update_one(
        {"_id": key, "state": OPEN}, {"$set": {"state": ACKED, "acked_by": user_id, "acked_at": _now()}}
    )
    return res.modified_count == 1


async def close(key: str, *, user_id: str, reason: str) -> bool:
    """Close an open or acknowledged alert with a required reason (P-l).

    Auto ``resolve`` (condition cleared) leaves ``close_reason`` unset so the UI can say
    "cleared by itself". A blank reason is refused — never close without text.
    """
    text = (reason or "").strip()
    if not text:
        raise ValueError("close reason is required")
    coll = _coll()
    if coll is None:
        return False
    now = _now()
    res = await coll.update_one(
        {"_id": key, "state": {"$in": [OPEN, ACKED]}},
        {
            "$set": {
                "state": RESOLVED,
                "resolved_at": now,
                "close_reason": text,
                "closed_by": user_id,
                "closed_at": now,
            }
        },
    )
    return res.modified_count == 1


def _duration_seconds(row: dict[str, Any]) -> int | None:
    start = row.get("opened_at") or row.get("first_seen")
    end = row.get("resolved_at") or row.get("closed_at")
    if not isinstance(start, datetime) or not isinstance(end, datetime):
        return None
    if start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    if end.tzinfo is None:
        end = end.replace(tzinfo=UTC)
    return max(0, int((end - start).total_seconds()))


async def scoped_counts(coll: Any, scope: dict[str, Any]) -> list[tuple[str, str, str, int]]:
    """``(state, category, severity, n)`` for open and acknowledged rows in ``scope``, uncapped.

    The list's ``counts`` and the bell summary both read this one aggregate, so the badge never trails the
    list (a capped row scan undercounted above its cap). Snooze is personal and never changes it.
    """
    out: list[tuple[str, str, str, int]] = []
    pipeline = [
        {"$match": {"state": {"$in": [OPEN, ACKED]}, **scope}},
        {"$group": {"_id": {"state": "$state", "category": "$category", "severity": "$severity"},
                    "n": {"$sum": 1}}},
    ]
    async for c in coll.aggregate(pipeline):
        k = c["_id"] or {}
        out.append((str(k.get("state")), str(k.get("category") or ""), str(k.get("severity")), int(c["n"])))
    return out


async def list_items(
    *,
    states: list[str],
    limit: int = 200,
    categories: list[str] | None = None, hidden: Iterable[str] = (),
    user_id: str = "",
    include_snoozed: bool = True,
) -> dict[str, Any]:
    """Inbox rows. ``categories`` (W8 scoped bell) is a Mongo filter: ``None`` = every category but ``hidden``.

    With ``user_id``, each row says whether this person has read it since it last (re)opened, and rows this
    person snoozed are left out unless ``include_snoozed`` (then they carry ``snoozed_until``).
    """
    from . import personal, scope as bell_scope

    coll = _coll()
    if coll is None:
        return {"items": [], "counts": {}, "available": False}
    scope: dict[str, Any] = bell_scope.mongo_filter(categories, hidden)  # W11 s4: one filter for every bell read
    rows = await coll.find({"state": {"$in": states}, **scope}).sort("last_seen", -1).limit(limit).to_list(
        length=limit
    )
    reads = await personal.read_map(user_id, [str(r["_id"]) for r in rows]) if user_id else {}
    snoozed = await personal.snoozed_map(user_id) if user_id else {}
    items = []
    for r in rows:
        until = snoozed.get(str(r["_id"]))
        if until is not None and not include_snoozed:
            continue
        items.append(_render_row(r, user_id=user_id, read_at=reads.get(str(r["_id"])), snoozed_until=until))
    counts: dict[str, int] = {}
    for state, _cat, sev, n in await scoped_counts(coll, scope):
        if state == OPEN:
            counts[sev] = counts.get(sev, 0) + n
    return {"items": items, "counts": counts, "available": True}


def _render_row(
    r: dict[str, Any], *, user_id: str, read_at: Any = None, snoozed_until: datetime | None = None
) -> dict[str, Any]:
    """One inbox row as the API shows it (the list and the single-item read share it)."""
    from . import personal

    item = {k: v for k, v in r.items() if k != "_id" and k not in _INTERNAL_ROW_FIELDS}
    item["id"] = r["_id"]
    if user_id:
        item["read"] = not personal.is_unread(r, read_at)
        if snoozed_until is not None:
            item["snoozed_until"] = snoozed_until.isoformat()
    duration = _duration_seconds(r)
    if duration is not None:
        item["duration_seconds"] = duration
    if r.get("state") == RESOLVED:
        reason = (r.get("close_reason") or "").strip()
        item["cleared_by_itself"] = not reason
    for t in ("first_seen", "last_seen", "acked_at", "resolved_at", "opened_at", "closed_at"):
        if isinstance(item.get(t), datetime):
            item[t] = item[t].isoformat()
    return item


async def render_one(row: dict[str, Any], *, user_id: str) -> dict[str, Any]:
    """A row already read in scope (``routes._item_in_scope``), with this person's read mark and snooze.

    Snoozed and resolved rows are shown as they are: a link (bell, email) may point at either.
    """
    from . import personal

    key = str(row["_id"])
    reads = await personal.read_map(user_id, [key]) if user_id else {}
    snoozed = await personal.snoozed_map(user_id) if user_id else {}
    return _render_row(row, user_id=user_id, read_at=reads.get(key), snoozed_until=snoozed.get(key))


async def sync_alertmanager(client: httpx.AsyncClient, am_url: str) -> int | None:
    """Mirror Alertmanager's active alerts into the inbox; resolve AM rows that stopped firing.

    Does not require Redis. ``startsAt`` becomes ``first_seen`` on insert so a Redis outage
    that delayed the first sync still records when Alertmanager actually fired.
    """
    coll = _coll()
    if coll is None:
        return None
    try:
        resp = await client.get(f"{am_url}/api/v2/alerts", params={"active": "true", "silenced": "false"})
        if resp.status_code >= 400:
            return None
        alerts = resp.json()
    except (httpx.RequestError, ValueError):
        return None
    firing: set[str] = set()
    edge_alert: dict[str, Any] | None = None  # W11 s05b round 3: the alert that folds into edge:bundle_trimmed
    for a in _without_sidecar_bell_alerts(alerts):  # W7 rule 7: one row per event (end of file)
        labels = a.get("labels") or {}
        name = str(labels.get("alertname") or "alert")
        if name == EDGE_BUNDLE_TRIMMED_ALERT:
            # No row of its own: one source of the edge:bundle_trimmed row. Held by an inhibit rule: listed, so
            # its part is not cleared, but not firing either (LABA-13 below).
            if edge_alert is None or not edge_alert["firing"]:
                edge_alert = {"firing": not (a.get("status") or {}).get("inhibitedBy"), "alert": a}
            continue
        key = f"am:{a.get('fingerprint') or name}"
        firing.add(key)
        if (a.get("status") or {}).get("inhibitedBy"):
            # W6F-LABA-ALERTS (LABA-13): held by an inhibit rule (e.g. the clock was set back, the
            # comparison may be false): neither open a row for it nor clear the one already open.
            continue
        if name == "RbiHopUnreachable":
            from . import producers  # W9 rule 7 review P3: evt:rbi.unavailable may tell this outage already

            if await producers.rbi_hop_alert_held(key):
                continue  # listed as firing, so an open row is not cleared; none is opened
        await upsert_firing_if_module(
            key,
            source="alertmanager",
            name=name,
            severity=str(labels.get("severity") or "warning"),
            summary=str((a.get("annotations") or {}).get("summary") or ""),
            labels=labels,
            first_seen=_parse_starts_at(a.get("startsAt")),
        )
    if edge_alert is None:
        await _edge_trim_alert_cleared()
    elif edge_alert["firing"]:
        a = edge_alert["alert"]
        await _edge_trim_alert_firing(
            severity=str((a.get("labels") or {}).get("severity") or "warning"),
            summary=str((a.get("annotations") or {}).get("summary") or ""),
            first_seen=_parse_starts_at(a.get("startsAt")),
        )
    async for row in coll.find({"source": "alertmanager", "state": {"$ne": RESOLVED}}, {"_id": 1}):
        if row["_id"] not in firing:
            await resolve(row["_id"])
    return len(firing) + (edge_alert is not None)


async def sync_licence() -> None:
    """Licence problems as inbox rows (one key per kind; resolved when the condition clears)."""
    from ..licensing.routes import _build_utilization
    from ..licensing.clock_guard import human_duration
    from ..licensing.schema import LicenseStatus
    from ..licensing.store import resolve_license_context

    ctx = await resolve_license_context()
    util = await _build_utilization(ctx)
    seats = util.get("named_seats") or {}
    used, cap = int(seats.get("active") or 0), int(seats.get("max") or 0)
    now = int(ctx.licence_clock or time.time())  # W6F LABA-12: dates count on the licence clock
    active: dict[str, tuple[str, str]] = {}
    if ctx.status == LicenseStatus.GRACE:
        active["licence.grace"] = ("critical", ctx.message)
    elif ctx.status == LicenseStatus.EXPIRED:
        active["licence.expired"] = ("critical", ctx.message)
    elif ctx.status == LicenseStatus.INVALID:
        active["licence.invalid"] = ("critical", ctx.message)
    elif ctx.status == LicenseStatus.UNVERIFIED:
        active["licence.unverified"] = ("critical", ctx.message)
    elif ctx.status == LicenseStatus.ACTIVE and ctx.payload and 0 <= ctx.payload.expires_at - now <= 30 * 86400:
        active["licence.expiring"] = ("warning", f"Expires in {(ctx.payload.expires_at - now) // 86400} days")
    if ctx.clock_behind_seconds:
        lost = human_duration(ctx.clock_behind_seconds)
        active["licence.clock_behind"] = (
            "warning",
            f"Licence time lost: {lost}. The appliance clock went back {lost}, so the licence ends {lost} early.",
        )
    if cap and used >= cap:
        active["licence.seats_full"] = ("critical", f"{used}/{cap} seats")
    elif cap and used >= 0.9 * cap:
        active["licence.seats_high"] = ("warning", f"{used}/{cap} seats")
    for name in ("licence.grace", "licence.expired", "licence.invalid", "licence.expiring",
                 "licence.seats_full", "licence.seats_high", "licence.clock_behind", "licence.unverified"):
        if name in active:
            sev, summary = active[name]
            await upsert_firing(f"lic:{name}", source="licence", name=name, severity=sev, summary=summary)
        else:
            await resolve(f"lic:{name}")


AI_ALERTS = {
    "ai.guard_down": "critical", "ai.isolation_failed": "critical", "ai.drill_failed": "critical",
    "ai.policy_stale": "warning", "ai.chain_failed": "critical", "ai.keywords_ready": "info",
}
PREVIEW_READY_DAYS = 7


async def sync_ai_guard() -> None:
    """AI guard problems as inbox rows, from the doctor rows (key ``ai:<name>``); resolved when the row is ok
    again or the module is off (the doctor then shows no AI rows)."""
    from ..honesty.routes import _ai_guard_rows

    status = {r["id"]: r.get("status") for r in await _ai_guard_rows()}
    active: dict[str, str] = {}
    if status.get("ai_guard_health") == "down" or status.get("ai_guard_cluster") == "down":
        active["ai.guard_down"] = "The AI guard is not answering or Envoy cannot reach it."
    if status.get("ai_guard_isolation") == "fail":
        active["ai.isolation_failed"] = "The AI guard isolation check failed."
    if status.get("ai_guard_drill") == "fail":
        active["ai.drill_failed"] = "The last leak drill failed."
    if status.get("ai_guard_policy") in ("degraded", "down"):
        active["ai.policy_stale"] = "The AI guard is not running the current policy."
    if status.get("ai_guard_chain") == "fail":
        active["ai.chain_failed"] = "The AI event record is not being written or failed its check."
    keywords_known = True
    if status:  # the module is on: rules still in preview after a week
        try:
            from ..ai_pack import policy_store

            cutoff = time.time() - PREVIEW_READY_DAYS * 86400
            # preview_start, as the AI rules page's "Preview over: review": a rule whose phrases or action changed
            # went back to preview then, whatever its age.
            old = [k for k in (await policy_store.load_stored()).keywords
                   if k.state == "preview" and k.preview_start <= cutoff]
            if old:
                active["ai.keywords_ready"] = f"{len(old)} keyword rule(s) in preview for over {PREVIEW_READY_DAYS} days."
        except Exception:  # noqa: BLE001 - unreadable store: leave that row as it is
            keywords_known = False
    # An alert resolves only when the rows behind it read ok (or the module is off). An unknown row (a dead drill
    # job, a blip in Envoy or Mongo) leaves an open alert as it is.
    rows_of = {
        "ai.guard_down": ("ai_guard_health", "ai_guard_cluster"), "ai.isolation_failed": ("ai_guard_isolation",),
        "ai.drill_failed": ("ai_guard_drill",), "ai.policy_stale": ("ai_guard_policy",),
        "ai.chain_failed": ("ai_guard_chain",),
    }
    for name, sev in AI_ALERTS.items():
        if name in active:
            await upsert_firing(f"ai:{name}", source="ai_guard", name=name, severity=sev, summary=active[name])
        elif name == "ai.keywords_ready":
            if keywords_known:
                await resolve(f"ai:{name}")
        elif not status or all(status.get(r) == "ok" for r in rows_of[name]):
            await resolve(f"ai:{name}")


async def sync_audit_trail() -> None:
    """Mirror verify_audit_chain_report status into the inbox."""
    from ..admin_audit_chain import verify_audit_chain_report

    if database.mongo_collection is None:
        return
    try:
        report = await verify_audit_chain_report()
    except Exception:
        logger.warning("inbox: audit trail verify failed", exc_info=True)
        return
    if not isinstance(report, dict):
        return
    status = str(report.get("status") or "")
    msgs = list(report.get("messages") or [])
    summary = str(msgs[0]) if msgs else ""
    for name in _AUDIT_STATUS_GUIDANCE:
        key = f"audit:{name}"
        if name == status and audit_trail_raises_banner(status):
            await upsert_firing(
                key,
                source="audit_trail",
                name=_AUDIT_STATUS_GUIDANCE[name],
                severity="critical" if status in _AUDIT_CRITICAL_STATUSES else "warning",
                summary=summary,
                labels={"status": status},
            )
        else:
            await resolve(key)


SIEM_EXPORT_PATH_KEY = "siem:export_path"


async def sync_siem_export_path() -> None:
    """W9-1e §12.4 / §13.11 (R4b item 3): the sidecar leader raises ``siem.export_path_not_ready``
    from the exporter heartbeat on ``not_ready`` and on ``exporter_down`` (a stopped exporter
    cannot raise it itself), never on ``degraded`` (a flap under 60 s, still sending), and
    resolves it otherwise (ready, degraded, export off). Uses the effective gate (R4d)."""
    import json as _json

    from ..integrations.log_export import EXPORTER_STATUS_KEY, export_path_from_heartbeat

    r = database.redis_client
    if r is None:
        return
    raw_cfg = await r.get("swg:integrations:log_export")
    cfg = _json.loads(raw_cfg) if raw_cfg else {}
    if not isinstance(cfg, dict) or not (
        cfg.get("enabled") and str(cfg.get("destination_type") or "none") in ("syslog", "webhook")
    ):
        await resolve(SIEM_EXPORT_PATH_KEY)
        return
    try:
        raw: Any = await r.get(EXPORTER_STATUS_KEY)
    except Exception as exc:  # noqa: BLE001
        raw = exc
    view = export_path_from_heartbeat(raw, time.time())
    state = view.get("state")
    if state in ("not_ready", "exporter_down"):
        reason = str(view.get("reason") or state)
        await upsert_firing(
            SIEM_EXPORT_PATH_KEY,
            source="siem",
            name="siem.export_path_not_ready",
            severity="warning",
            summary=(
                "SIEM export path is down: events are held on the box until it is back "
                f"({'exporter_down' if state == 'exporter_down' else 'egress_not_ready:' + reason})."
            ),
            labels={"state": str(state), "reason": reason},
        )
        return
    await resolve(SIEM_EXPORT_PATH_KEY)


_ENVOY_CERT_FILES = ("ca.crt", "server.crt", "server.key")
_envoy_certs_state = ""


async def sync_envoy_certs_incomplete() -> str:
    """Warn when certs/envoy lacks one of its three TLS files. Returns what was found:
    ``complete``, ``incomplete`` or ``unknown``.

    On an appliance the sidecar does not see that folder: its /certs is the public copy (two
    certificates, no key), so looking there said "missing" on every healthy box. The certificate
    manager keeps the folder and reports on it by file name; that report is what is judged here.
    No report (no answer, a refused read, an older manager, a folder it cannot read): unknown.
    Then no warning is raised and an open one is left as it is.
    """
    global _envoy_certs_state
    from ..certificates import envoy_files_report

    key = "cert:envoy_incomplete"
    report = await envoy_files_report() or {}
    listed = report.get("missing")
    missing = [n for n in _ENVOY_CERT_FILES if isinstance(listed, list) and n in listed]
    state, summary = str(report.get("state") or ""), ""
    if state == "incomplete" and report.get("folder") is False:
        summary = "certs/envoy is missing"
    elif state == "incomplete" and missing:
        summary = f"missing {', '.join(missing)}"
    elif state != "complete":
        state = "unknown"
    if state != _envoy_certs_state:
        _envoy_certs_state = state
        if state == "unknown":
            logger.warning(
                "inbox: the certificate manager did not say what certs/envoy holds (%s); "
                "the incomplete-folder warning is not judged until it does",
                report.get("reason") or "no report",
            )
    if state == "complete":
        await resolve(key)
    elif state == "incomplete":
        await upsert_firing(
            key, source="certificates", name="cert.envoy_incomplete", severity="warning", summary=summary
        )
    return state


async def sync_intranet_not_applied() -> None:
    """Warn when a saved intranet range was dropped because it overlaps the appliance.

    Reads ``config/dynamic/docker-networks.json`` via the same helpers as
    ``admin_network`` — never calls Docker from the sidecar.
    """
    from pathlib import Path

    try:
        from .. import proxy_dest_guard
    except Exception:
        return
    cidrs: list[str] = []
    try:
        repo = Path(__file__).resolve().parents[3]
        cidrs = proxy_dest_guard.load_intranet_allowlist_file(repo)
    except Exception:
        cidrs = []
    if not cidrs and database.redis_client is not None:
        try:
            from ..redis_call import redis_call_or_none
            import json as _json

            raw = await redis_call_or_none(database.redis_client.get, proxy_dest_guard.INTRANET_ALLOWLIST_REDIS_KEY)
            if isinstance(raw, (bytes, bytearray)):
                raw = raw.decode("utf-8", errors="replace")
            if isinstance(raw, str) and raw.strip():
                parsed = _json.loads(raw)
                if isinstance(parsed, list):
                    cidrs = [str(c) for c in parsed]
                elif isinstance(parsed, dict) and isinstance(parsed.get("cidrs"), list):
                    cidrs = [str(c) for c in parsed["cidrs"]]
        except Exception:
            logger.warning("inbox: intranet allowlist redis read failed", exc_info=True)
            cidrs = []
    if not cidrs:
        await resolve("network:intranet_not_applied")
        return

    dyn = proxy_dest_guard.dynamic_guard_dir()
    subnets, snap_err = proxy_dest_guard.docker_snapshot_subnets_for_status(dyn)
    if snap_err is not None:
        # No snapshot, or unreadable: unknown — do not warn that a range was not applied.
        await resolve("network:intranet_not_applied")
        return
    entries = proxy_dest_guard.intranet_allowlist_entries_status(cidrs, subnets)
    dropped = [e for e in entries if not e.get("applied")]
    if dropped:
        sample = dropped[0]
        await upsert_firing(
            "network:intranet_not_applied",
            source="network",
            name="network.intranet_not_applied",
            severity="warning",
            summary=f"{sample.get('cidr')}: {sample.get('reason')}",
            labels={"count": str(len(dropped))},
        )
    else:
        await resolve("network:intranet_not_applied")


async def sync_unknown_modules() -> None:
    """Surface unknown names in SWG_MODULES_ENABLED on Health / inbox."""
    try:
        from ..metrics_api import unknown_modules_in_settings
    except Exception:
        return
    try:
        unknown = unknown_modules_in_settings()
    except Exception:
        logger.warning("inbox: unknown module check failed", exc_info=True)
        return
    key = "settings:unknown_module"
    if not unknown:
        await resolve(key)
        return
    sample = unknown[0]
    await upsert_firing(
        key,
        source="settings",
        name="settings.unknown_module",
        severity="warning",
        summary=f"unknown module name {sample} in the appliance settings",
        labels={"modules": ",".join(unknown)},
    )


async def sync_appeal_base() -> None:
    """Warn while the block page's forms post where no staff browser reaches the appliance."""
    from .. import config
    from ..appeal_base import INBOX_KEY, INBOX_NAME

    why = config.appeal_base_problem()
    if not why:
        await resolve(INBOX_KEY)
        return
    await upsert_firing(INBOX_KEY, source="settings", name=INBOX_NAME, severity="warning", summary=why)


EDGE_BUNDLE_TRIMMED_KEY = "edge:bundle_trimmed"
# W11 s05b round 3 (CTO ruling W11 S05B round 2, Q1 (b)): the Prometheus alert on the same gauge has no row of its
# own; it is the row's second source. Each source keeps its part on the row document, never in ``labels`` (the
# console reads count, timed and exact there) and never in the API answer (``_render_row``): True while it sees
# allows left out, False once it saw them back, absent while it has not seen this row. The row resolves only when
# both parts are clear; one source never clears the other's part, and a source that cannot tell changes nothing.
EDGE_BUNDLE_TRIMMED_ALERT = "EdgePolicyBundleTrimmed"
EDGE_TRIM_GAUGE_PART = "edge_trim_gauge"  # written by sync_edge_bundle_trimmed (the background leader)
EDGE_TRIM_ALERT_PART = "edge_trim_alert"  # written by sync_alertmanager (every worker)
_INTERNAL_ROW_FIELDS = frozenset({EDGE_TRIM_GAUGE_PART, EDGE_TRIM_ALERT_PART})


async def _edge_trim_part(part: str, value: bool, **also: Any) -> None:
    """Set one source's part on the edge row (and ``also`` fields); never creates the row."""
    coll = _coll()
    if coll is None:
        return
    flt: dict[str, Any] = {"_id": EDGE_BUNDLE_TRIMMED_KEY}
    if not also:
        flt[part] = {"$ne": value}
    await coll.update_one(flt, {"$set": {part: value, **also}})


async def _edge_trim_resolve_if_both_clear() -> None:
    """``resolve`` the edge row only while both parts are clear (the gauge part False, the alert part not True), in
    the one write: another worker may set the alert part between a source's own part write and this one (round 4,
    race D)."""
    coll = _coll()
    if coll is None:
        return
    await coll.update_one(
        {
            "_id": EDGE_BUNDLE_TRIMMED_KEY, "state": {"$ne": RESOLVED},
            EDGE_TRIM_GAUGE_PART: False, EDGE_TRIM_ALERT_PART: {"$ne": True},
        },
        {
            "$set": {"state": RESOLVED, "resolved_at": _now()},
            "$unset": {"close_reason": "", "closed_by": "", "closed_at": ""},
        },
    )


async def _edge_trim_gauge_cleared() -> None:
    """The gauge sync saw no allow left out. It resolves the row only if it had seen this row (a row the alert just
    opened carries no gauge part yet) and the alert is not firing; else the row waits for the alert to resolve."""
    coll = _coll()
    if coll is None:
        return
    row = await coll.find_one({"_id": EDGE_BUNDLE_TRIMMED_KEY}, {EDGE_TRIM_GAUGE_PART: 1})
    if row is None:
        return
    await _edge_trim_part(EDGE_TRIM_GAUGE_PART, False)
    if EDGE_TRIM_GAUGE_PART in row:
        await _edge_trim_resolve_if_both_clear()


async def _edge_trim_open(
    *, severity: str, summary: str, first_seen: datetime | None, labels: dict[str, str] | None = None
) -> None:
    """Open, reopen or refresh the edge row: its only opening writer (round 4, RULING (CTO) W11 S05B ROUND 4).

    The gauge sync (the leader) and the alert sync (every worker) both open this row. ``upsert_firing`` reads the row
    and then writes, so both could read it resolved and both count the reopen (``upsert_firing`` is not changed
    here). Each step below is one atomic write:
    1. insert the open row (``DuplicateKeyError``: it is there);
    2. reopen it only while it is resolved (count + 1, as ``upsert_firing`` reopens): one writer per reopen;
    3. else refresh it only while it is not resolved, state kept (acknowledged stays acknowledged).
    If 2 and 3 both match nothing, the row was resolved in between: the steps run once more, never more, then a
    warning (the next sync opens it).

    ``labels`` (count, timed and exact) are the gauge sync's, written on every step. ``labels`` None (the alert path,
    round 4b): an insert or a reopen writes ``{}``, so a row the alert opens shows none until the gauge sync writes
    them (the gauge's clear leaves a resolved row with the last occurrence's counts); a refresh leaves them as they
    are, so the alert never writes ``{}`` over the gauge's current counts.
    """
    from pymongo.errors import DuplicateKeyError

    coll = _coll()
    if coll is None:
        return
    name = "edge.bundle_trimmed"
    title, todo = guidance(name, summary)
    for attempt in (1, 2):
        now = _now()
        seen = first_seen or now
        fields: dict[str, Any] = {
            "severity": severity, "title": title, "summary": summary or title, "what_to_do": todo,
            "last_seen": now, "category": category_for(name, severity),
        }
        if labels is not None:
            fields["labels"] = labels
        try:
            await coll.insert_one({
                "_id": EDGE_BUNDLE_TRIMMED_KEY, "source": "edge_policy", "name": name, **fields,
                "labels": labels or {}, "state": OPEN, "first_seen": seen, "count": 1, "opened_at": seen,
            })
            return
        except DuplicateKeyError:
            pass
        reopened = await coll.update_one(
            {"_id": EDGE_BUNDLE_TRIMMED_KEY, "state": RESOLVED},
            {
                "$set": {
                    "source": "edge_policy", "name": name, **fields, "labels": labels or {}, "state": OPEN,
                    "opened_at": seen,
                },
                "$inc": {"count": 1},
                "$unset": {
                    "resolved_at": "", "acked_by": "", "acked_at": "", "close_reason": "", "closed_by": "",
                    "closed_at": "",
                },
            },
        )
        if reopened.matched_count:
            return
        refreshed = await coll.update_one(
            {"_id": EDGE_BUNDLE_TRIMMED_KEY, "state": {"$ne": RESOLVED}}, {"$set": fields}
        )
        if refreshed.matched_count:
            return
    logger.warning(
        "inbox: %s was resolved between the reopen and the refresh on pass %d of 2; the next sync opens it",
        EDGE_BUNDLE_TRIMMED_KEY, attempt,
    )


async def _edge_trim_alert_firing(*, severity: str, summary: str, first_seen: datetime | None) -> None:
    """Alertmanager lists the alert as firing: mark the row, and open it when it is not open (the alert came first,
    or after the row cleared). A row it opens or reopens has no labels until the gauge sync writes them; on a row
    that is open it leaves the gauge sync's labels as they are.

    The part is set before the row opens, so the gauge sync never resolves the row in between. It is set again at the
    end, also when the row was already open (round 4, race B: the gauge sync may insert the row between the first
    part write, which then had no row, and the read), but only on a row that is not resolved (round 4, race D: a
    clear on another worker that resolved it after the read is not undone here; the next sync tells)."""
    coll = _coll()
    if coll is None:
        return
    await _edge_trim_part(EDGE_TRIM_ALERT_PART, True, last_seen=_now())
    row = await coll.find_one({"_id": EDGE_BUNDLE_TRIMMED_KEY}, {"state": 1})
    if row is None or row.get("state") == RESOLVED:
        await _edge_trim_open(severity=severity, summary=summary, first_seen=first_seen)
    await coll.update_one(
        {"_id": EDGE_BUNDLE_TRIMMED_KEY, "state": {"$ne": RESOLVED}, EDGE_TRIM_ALERT_PART: {"$ne": True}},
        {"$set": {EDGE_TRIM_ALERT_PART: True}},
    )


async def _edge_trim_alert_cleared() -> None:
    """Alertmanager answered and does not list the alert: clear its part; the row resolves only if the gauge sync
    last saw no allow left out (absent, it has not read one: unknown, so the row stays)."""
    coll = _coll()
    if coll is None:
        return
    await coll.update_one(
        {"_id": EDGE_BUNDLE_TRIMMED_KEY, EDGE_TRIM_ALERT_PART: True}, {"$set": {EDGE_TRIM_ALERT_PART: False}}
    )
    await _edge_trim_resolve_if_both_clear()


async def sync_edge_bundle_trimmed() -> str:
    """W11 s05b: open while the published edge bundle leaves allow entries out (``bundle_trim`` in the live
    snapshot, the value of ``swg_edge_bundle_trimmed_allows``), resolved otherwise. Returns ``trimmed``,
    ``not_trimmed``, ``off`` (edge policy off) or ``unknown`` (no readable snapshot: the row is left as it is).
    Round 3: it is the gauge part of the row; with the alert part firing, a bundle that fits leaves the row open."""
    from .. import config
    from ..edge_policy.snapshot_builder import read_snapshot_status, trimmed_allows_of

    if not config.EDGE_POLICY_ENABLED:
        await _edge_trim_gauge_cleared()
        return "off"
    status = read_snapshot_status("global")
    record = status.get("bundle_trim")
    n = trimmed_allows_of(record) if status.get("ready") else None
    if n is None:
        return "unknown"
    if n == 0:
        await _edge_trim_gauge_cleared()
        return "not_trimmed"
    timed, exact = record.get("timed"), record.get("exact")
    # The part first, so the Alertmanager sweep never resolves an open row in between; again after a first insert.
    await _edge_trim_part(EDGE_TRIM_GAUGE_PART, True)
    await _edge_trim_open(
        severity="warning",
        first_seen=None,
        summary=(
            f"{n} allow entries are left out of the proxy's policy bundle so it fits ({timed} timed, {exact} exact); "
            "the appliance checks those sites. No block is left out."
        ),
        labels={"count": str(n), "timed": str(timed), "exact": str(exact)},
    )
    await _edge_trim_part(EDGE_TRIM_GAUGE_PART, True)
    return "trimmed"


# W11 M6 (FINDING W11-SCOPED-BUILD-SKIPPED-NOT-SHOWN): edge builds skipped because the scoped-host set cannot be read
# or carried (the builder's scoped_skip record, edge_policy/snapshot_builder.py). One source, no Alertmanager part.
EDGE_BUILD_SKIPPED_KEY = "edge:build_skipped"
GUIDANCE["edge.build_skipped"] = (
    "Gateway policy updates are paused",
    "Amastan could not build the gateways' policy: a person or group rule cannot be sent to them, or the rule store "
    "could not be read. The gateways keep the last policy they had, so changes made since then, new blocks included, "
    "do not reach them until this is fixed. Open Protect web › Rules and check the newest person or group rules, "
    "especially category rules. If they look right, check the database on System › Service status.",
)


async def sync_edge_build_skipped() -> str:
    """Open while the edge builds are skipped for the scoped set, resolved after a good build. Returns ``skipped``,
    ``ok``, ``off`` (edge policy off: resolved) or ``unknown`` (no readable record or snapshot: the row is left as it
    is). Raised once per tenant and rule revision: every sync upserts the one row, so while it is open or acknowledged
    the same revision neither reopens it nor notifies again (its ``count`` stays), and a new revision updates its
    summary and labels. Resolved, it reopens on the next skip, as every inbox row does. The summary carries the reason
    code and the revision, never a host."""
    from .. import config
    from ..edge_policy.snapshot_builder import read_scoped_skip, read_snapshot_status

    if not config.EDGE_POLICY_ENABLED:
        await resolve(EDGE_BUILD_SKIPPED_KEY)
        return "off"
    readable, skip = read_scoped_skip("global")
    if not readable:
        return "unknown"
    if skip is None:
        if not read_snapshot_status("global").get("ready"):
            return "unknown"
        await resolve(EDGE_BUILD_SKIPPED_KEY)
        return "ok"
    reason = skip["reason"]
    rev = "unknown" if skip["rev"] is None else str(skip["rev"])
    await upsert_firing(
        EDGE_BUILD_SKIPPED_KEY,
        source="edge_policy",
        name="edge.build_skipped",
        severity="warning",
        summary=(
            f"Gateway policy builds are skipped ({reason}, rule revision {rev}); the gateways keep the policy they had."
        ),
        labels={"reason": reason, "rev": rev},
    )
    return "skipped"


PASSWORD_LIST_KEY = "security:password_list_missing"


async def sync_password_list() -> None:
    """Critical while the common-password list cannot be read (F-016 / W2-PF6): password changes refused."""
    from ..password_policy import common_password_list_problem

    why = common_password_list_problem()
    if not why:
        await resolve(PASSWORD_LIST_KEY)
        return
    await upsert_firing(
        PASSWORD_LIST_KEY, source="settings", name="security.password_list_missing", severity="critical", summary=why
    )


# W8 bell (spec §8): every check the background loop runs, with the name the bell shows when it did not answer.
CHECK_LABELS: dict[str, str] = {
    "alertmanager": "Alert rules (Alertmanager)",
    "licence": "Licence",
    "ai_guard": "AI guard",
    "audit_trail": "Admin Changes trail check",
    "envoy_certs": "Proxy certificate folder",
    "intranet": "Intranet ranges",
    "unknown_modules": "Module names in the appliance settings",
    "appeal_base": "Block page appeal address",
    "password_list": "Common-password list",
    "dlp_flags": "Data leak flags",
    "agents": "PC agent check-ins",
    "lookalike": "Look-alike site blocks",
    "siem_export_path": "SIEM export path",
    "edge_bundle_trim": "Proxy policy bundle size",
    "edge_build_skipped": "Proxy policy updates",
}
# A check older than this (three loop intervals) is reported as not checked lately.
STALE_AFTER_SECONDS = 3 * SYNC_MIN_SECONDS
_META_COLLECTION = "notifications_inbox_meta"


def _meta_coll():
    if database.mongo_collection is None:
        return None
    return database.mongo_collection.database[_META_COLLECTION]


async def _record_checks(results: dict[str, bool], *, full: bool) -> None:
    """Store what each check found (shared by every sidecar) and, after a full run, the bell's ``as_of``."""
    meta = _meta_coll()
    if meta is None:
        return
    now = _now()
    for name, ok in results.items():
        await meta.update_one({"_id": f"check:{name}"}, {"$set": {"ok": bool(ok), "at": now}}, upsert=True)
    if full:
        await meta.update_one({"_id": "sync"}, {"$set": {"as_of": now}}, upsert=True)


async def sync_status() -> tuple[datetime | None, list[dict[str, str]]]:
    """(time of the last full background run, checks that did not answer / never ran / not lately)."""
    meta = _meta_coll()
    if meta is None:
        return None, [{"id": k, "label": v, "reason": "never_ran"} for k, v in _check_labels().items()]
    docs = {str(d.get("_id")): d async for d in meta.find({})}

    def _aware(v: Any) -> datetime | None:
        if not isinstance(v, datetime):
            return None
        return v if v.tzinfo is not None else v.replace(tzinfo=UTC)

    now = _now()
    unchecked: list[dict[str, str]] = []
    for name, label in _check_labels().items():
        d = docs.get(f"check:{name}")
        at = _aware((d or {}).get("at"))
        if d is None or at is None:
            reason = "never_ran"
        elif not d.get("ok"):
            reason = "failed"
        elif (now - at).total_seconds() > STALE_AFTER_SECONDS:
            reason = "stale"
        else:
            continue
        unchecked.append({"id": name, "label": label, "reason": reason})
    return _aware((docs.get("sync") or {}).get("as_of")), unchecked


async def sync_producers() -> dict[str, bool]:
    """Every inbox check except Alertmanager (run by the background loop on the leader). Never raises."""
    from . import producers

    steps: list[tuple[str, Any, Any]] = [
        ("licence", sync_licence, None),
        ("ai_guard", sync_ai_guard, None),
        ("audit_trail", sync_audit_trail, None),
        ("envoy_certs", sync_envoy_certs_incomplete, lambda r: r != "unknown"),
        ("intranet", sync_intranet_not_applied, None),
        ("unknown_modules", sync_unknown_modules, None),
        ("appeal_base", sync_appeal_base, None),
        ("password_list", sync_password_list, None),
        ("dlp_flags", producers.sync_dlp_flags, lambda r: r is not None),
        ("agents", producers.sync_agents_not_checked_in, lambda r: r is not None),
        ("lookalike", producers.sync_lookalike_blocks, lambda r: r is not None),
        ("rbi_unavailable", producers.sync_rbi_unavailable, None),  # W9 rule 7 notices part 1
        ("siem_delivery", producers.sync_siem_delivery_failing, lambda r: r is not None),  # part 2
        ("metrics_push", producers.sync_metrics_push_failing, lambda r: r is not None),  # part 3
        ("siem_export_path", sync_siem_export_path, None),
        ("edge_bundle_trim", sync_edge_bundle_trimmed, lambda r: r != "unknown"),
        ("edge_build_skipped", sync_edge_build_skipped, lambda r: r != "unknown"),
    ]
    results: dict[str, bool] = {}
    for name, fn, judge in steps:
        try:
            r = await fn()
            results[name] = True if judge is None else bool(judge(r))
        except Exception:
            logger.warning("inbox: %s sync failed", name, exc_info=True)
            results[name] = False
    for event_name in EVENT_ONLY_NAMES:  # R3: clear rows an older build opened for an event
        try:
            await resolve(f"evt:{event_name}")
        except Exception:
            logger.warning("inbox: could not clear the %s event row", event_name, exc_info=True)
    try:
        await _record_checks(results, full=True)
    except Exception:
        logger.warning("inbox: could not record the check results", exc_info=True)
    return results


async def sync_if_due(client: httpx.AsyncClient, am_url: str, *, force: bool = False) -> None:
    """Alertmanager + every other check, at most every SYNC_MIN_SECONDS in this process.

    No GET handler calls this any more (W8, spec §8): the background loop runs the checks.
    """
    global _last_sync
    if not force and time.monotonic() - _last_sync < SYNC_MIN_SECONDS:
        return
    _last_sync = time.monotonic()
    try:
        await sync_alertmanager(client, am_url)
    except Exception:
        logger.warning("inbox: alertmanager sync failed", exc_info=True)
    await sync_producers()


async def _alertmanager_sync_sleep(seconds: float) -> None:
    """Sleep helper (tests replace it to drive the background loop)."""
    await asyncio.sleep(seconds)


def _alertmanager_url_for_sync() -> str:
    from .query import _alertmanager_url

    return _alertmanager_url()


def _alertmanager_http_client(**kwargs: Any) -> httpx.AsyncClient:
    """Build an HTTP client for background AM sync (tests inject a live client)."""
    timeout = kwargs.pop("timeout", 3.0)
    return httpx.AsyncClient(timeout=timeout, **kwargs)


async def background_alertmanager_sync_task() -> None:
    """Pull Alertmanager into Mongo without waiting for a console bell GET (N25c / F-347).

    Runs on every sidecar: upsert-by-fingerprint is idempotent across workers, so the Alertmanager
    pull must not depend on the Redis background-leader lock (unavailable during a Redis outage).
    W8 (spec §8): the bell's GETs are read-only, so the other checks run here too, on the leader only
    (one run per interval for the whole appliance); the summary says when they last ran.
    Bounded by ``SYNC_MIN_SECONDS``; never raises out of the loop when AM or Mongo is down.
    """
    indexes_ready = False
    while True:
        try:
            await _alertmanager_sync_sleep(float(SYNC_MIN_SECONDS))
            if database.shutdown_event is not None and database.shutdown_event.is_set():
                return
            if not indexes_ready:
                try:
                    from . import personal

                    await personal.ensure_indexes()
                    indexes_ready = database.mongo_collection is not None
                except Exception:
                    logger.warning("inbox: bell index setup failed; retried next tick", exc_info=True)
            am_url = _alertmanager_url_for_sync()
            async with _alertmanager_http_client() as client:
                found = await sync_alertmanager(client, am_url)
            try:
                await _record_checks({"alertmanager": found is not None}, full=False)
            except Exception:
                logger.warning("inbox: could not record the alertmanager check", exc_info=True)
            await _sync_alerts_notify_path_step()  # W9-5b R3: any process that sees its inputs (end of file)
            if database.background_leader:
                await sync_producers()
        except asyncio.CancelledError:
            raise
        except StopAsyncIteration:
            # Test harness ends the loop via the sleep hook; never swallow it.
            raise
        except Exception:
            logger.warning("inbox: background alertmanager sync failed", exc_info=True)


# W6F-LABA-SIGNIN (LABA-11). Kept at the end of the file so the line cites above stay valid.
GUIDANCE["system.directory_unreachable"] = (
    "Company directory (AD / LDAP) not answering",
    "Users who sign in with their company account cannot sign in; a local appliance account still works. "
    "Check that the domain controller is running and reachable from the appliance (network, firewall). "
    "Service status shows the Company directory row; this clears by itself when the directory answers again.",
)

# W6F-AI-WEIGHTS (P1): the AI service answered "ready" while its page-model checks all failed.
# Kept at the end of the file so the line cites above stay valid.
GUIDANCE["AiChecksFailing"] = (
    "AI checks are failing",
    "Most checks of sites your rules do not know fail, so those sites are blocked (unless set to fail open) "
    "until the AI works again. Open System › Service status: the AI engine row says why. Check the triton container log; weights "
    "that do not match this version fail every check.",
)
_ALERT_MODULE["AiChecksFailing"] = "ai-edge"

# W6F AI-WEIGHTS R3: the page model was busy (ai-lite 429), not broken. Capacity warning.
GUIDANCE["AiPageModelBusy"] = (
    "The AI page check is too busy",
    "The AI gets more page checks than it runs at once, so some sites your rules do not know are blocked "
    "(unless set to fail open) while it is busy. The AI itself works. Check the traffic and System › Service status; if it "
    "stays, the appliance needs more AI capacity.",
)
_ALERT_MODULE["AiPageModelBusy"] = "ai-edge"


# ---------- W9-5b part 4 round 2 (FINDING W9-AM-NOTIFY-SILENT-DROP): the alert notices path ----------
# Kept at the end of the file so the line cites above stay valid. The judgement is notify_path.py; the
# Health row is metrics_api._alerts_notify_path_rows (rulings R1-R8, team/briefs/w9-5b-notify-signal.md).

ALERTS_NOTIFY_PATH_KEY = "alerts:notify_path"
_ALERTS_NOTIFY_PATH_CHECK = "alerts_notify_path"
CHECK_LABELS[_ALERTS_NOTIFY_PATH_CHECK] = "Alert notices path"
GUIDANCE["alerts.notify_path_not_ready"] = (
    "Alert notices are held: the management egress is closed",
    "Alertmanager sends PagerDuty, Slack and webhook notices from the management address, and the "
    "management egress is not ready, so they are held and retried every 5 minutes; a notice for a problem "
    "that clears first is never sent. Open System › Service status: the Alert notices path row gives the reason. Check the "
    "management network and that your firewall lets the management address out. This clears by itself "
    "when the egress is ready again.",
)


def _check_labels() -> dict[str, str]:
    """CHECK_LABELS without the alert notices path where it does not apply (ruling R7: the Lite pack, lab
    layout lite), so the bell never lists a check that is never run there."""
    from .notify_path import applies

    try:
        here = applies()
    except Exception:  # noqa: BLE001 - cannot tell: keep the check listed, never hide it
        logger.warning("inbox: alert notices path applicability unknown", exc_info=True)
        here = True
    if here:
        return dict(CHECK_LABELS)
    return {k: v for k, v in CHECK_LABELS.items() if k != _ALERTS_NOTIFY_PATH_CHECK}


async def sync_alerts_notify_path() -> bool:
    """Raise ``alerts.notify_path_not_ready`` while Alertmanager is on the management egress, an
    outside receiver is set up and the egress is not ready; resolve it otherwise (ready, degraded:
    still sending, egress not used, no outside receiver). Cannot tell (R5): leave an open notice as it
    is, raise none, and return False (the bell shows the check as not answered). True otherwise."""
    from .notify_path import DETAIL, view

    v = await view()
    if v is None:
        return True
    state = v.get("state")
    if state == "cannot_tell":
        logger.warning("inbox: alert notices path cannot be told (%s)", v.get("reason"))
        return False
    if state == "not_ready":
        reason = str(v.get("reason") or "egress_not_ready:unknown")
        await upsert_firing(
            ALERTS_NOTIFY_PATH_KEY,
            source="alerts",
            name="alerts.notify_path_not_ready",
            severity="warning",
            summary=f"{DETAIL['not_ready']} ({reason})",
            labels={"state": "not_ready", "reason": reason, "receiver": str(v.get("receiver") or "")},
        )
        return True
    await resolve(ALERTS_NOTIFY_PATH_KEY)
    return True


async def _sync_alerts_notify_path_step() -> None:
    """Ruling R3 (a): run on every process that sees the inputs, leader or not (only sidecar-a has the
    PagerDuty volume and the host agent's socket; the leader may be sidecar-b). The upsert and the
    resolve are idempotent, so two runners in one tick leave one notice. Never raises."""
    from .notify_path import applies

    try:
        if not applies():
            return
        ok = await sync_alerts_notify_path()
    except Exception:
        logger.warning("inbox: alert notices path sync failed", exc_info=True)
        ok = False
    try:
        await _record_checks({_ALERTS_NOTIFY_PATH_CHECK: ok}, full=False)
    except Exception:
        logger.warning("inbox: could not record the alert notices path check", exc_info=True)


# W9 rule 7 notices (team/briefs/w9-rule7-notices.md): the producers.py syncs the leader checks run.
# Kept below the cited sections so their line cites stay valid.
CHECK_LABELS["rbi_unavailable"] = "Safe browsing (remote browser)"
CHECK_LABELS["siem_delivery"] = "SIEM delivery"
GUIDANCE["siem.delivery_failing"] = (
    "The SIEM is not taking events",
    "Events for your SIEM are held on the appliance and sent in order when it answers again; if the hold fills "
    "up, the oldest are dropped and a gap event in the SIEM says how many. Open Send to SIEM under Reports: it "
    "shows the last error. Check that the SIEM is up and can be reached from the management address, then use "
    "Send test event. This clears by itself when delivery works again.",
)
CHECK_LABELS["metrics_push"] = "Metrics push"
# The customer step rule (FINDING W9-HOLD-STEPS-NO-SHELL): there is no console page for the push, so the API
# detail comes only after the hold-bell's support label.
from .catalog import GOBLIN_HOLD_SUPPORT_LABEL as _SUPPORT_LABEL  # noqa: E402

GUIDANCE["metrics.push_failing"] = (
    "Metrics push is failing",
    "The appliance's metrics are not reaching one of your remote_write endpoints, so your monitoring has a gap "
    "until they do. Check that the endpoint is up, reachable from the appliance and still accepts its token and "
    "CA. If it stays, contact Amastan support. This clears by itself when samples leave again. "
    + _SUPPORT_LABEL
    + "GET /admin/metrics-export/push (superadmin console session) gives each destination's last sample and "
    "failed count; the metrics-push container log has the sending error.",
)
# Same rule for the remote browser (Alertmanager RbiHopUnreachable and the sidecar rbi.unavailable row): the hop
# container names and the API path come only after the support label. Set here so the line cites above stay valid.
_RBI_HOP_WHAT_TO_DO = (
    "Sites set to 'open safely' cannot open. If this does not clear, contact Amastan support (on Community, the "
    "community portal). "
    + _SUPPORT_LABEL
    + "check the Goblin hop containers (goblin-control, goblin-proxy, goblin-runner, goblin-turn) and "
    "GET /admin/rbi/status."
)
GUIDANCE["RbiHopUnreachable"] = ("Remote browser unavailable", _RBI_HOP_WHAT_TO_DO)
GUIDANCE["rbi.unavailable"] = ("Remote browser unavailable", _RBI_HOP_WHAT_TO_DO)


# W11 s05b: allow entries left out of the proxy's policy bundle so it fits (edge_policy/bundle_trim.py).
# Kept at the end of the file so the line cites above stay valid.
GUIDANCE["edge.bundle_trimmed"] = (
    "Some allowed sites are checked by the appliance, not the proxy",
    "The allow and block lists are too large for the proxy's policy bundle, so Amastan leaves some allow entries "
    "out of it (allows without an end time first). Those sites are then checked by the appliance; if the appliance "
    "check is down, they are blocked until it is back (the gateway fails closed by default). A left-out allow with "
    "an end time is checked on every request, so it ends on time. No block is ever left out. To bring them back "
    "into the proxy, remove allow entries you no longer need.",
)


# W11 s4 (D1): a person given more than their group. English only, like every entry; text: W8 (v3, 25 Dec).
# Kept at the end of the file so the line cites above stay valid.
GUIDANCE["rules.more_than_group"] = (
    "A person was given more than their group",
    "A rule for one person gives them more access to a site or category than their groups do. Open Protect web › "
    "Rules and check that this person needs it. If so, acknowledge this item; "
    "that records who accepted it. If not, remove or narrow the rule, or give the access through a group. If the "
    "person's groups could not be read when the rule was saved, the check could not be done and this is raised "
    "anyway: check the directory on System › Service status, then decide. This stays open until an admin "
    "acknowledges it.",
)
GUIDANCE["rules.more_than_group.import"] = (
    "A rules import gave people more than their groups",
    "The rules import gave some people more access to sites or categories than their groups give them; the item "
    "shows how many. Open Protect web › Rules and review those person rules. Acknowledge the ones that are "
    "meant, and remove or narrow the rest, or move them to a group. This stays open until an admin acknowledges "
    "it.",
)


# W7 rule 7 (RULING (CTO) W7 RULE 7 SELF-CHECK, W7 WIPE ALERT PATH): the endpoint activity family
# (endpoint_activity/signals.py). The sidecar opens all three where the failure happens, on every pack, with no
# Prometheus needed. English only, like every entry. Kept at the end of the file so the line cites above stay valid.
GUIDANCE["endpoint_activity.wipe_overdue"] = (
    "Endpoint activity that was turned off is still stored",
    "An admin turned endpoint activity off (or this appliance was installed with it off) and the collected rows "
    "were to be deleted, but the deletion has waited more than 10 minutes: the database or the switch store does "
    "not answer. Until it is done, the rows the admin turned off are still kept on the appliance. The appliance "
    "retries by itself every 30 seconds. Check System › Service status: the database must be working. This clears "
    "by itself once the rows are deleted.",
)
GUIDANCE["endpoint_activity.trail_lost"] = (
    "Endpoint activity rows were deleted with no admin trail row",
    "Endpoint activity rows were deleted as asked, but neither the admin trail nor the copy kept on the appliance "
    "could take the record of the deletion, so Admin changes does not show it. Check System › Service status: the "
    "database and the appliance disk. This does not clear by itself: note it, then acknowledge it.",
)
GUIDANCE["endpoint_activity.retention_failing"] = (
    "Old endpoint activity is not deleted on time",
    "The appliance could not apply the endpoint activity retention (the Endpoint activity row of the Retention "
    "settings), so rows older than it "
    "stay stored. Check System › Service status: the database must be working. It is tried again at every start "
    "and at every save of the retention; this clears by itself when it is applied.",
)

# W7 rule 7 (RULING (CTO) W7 WIPE ALERT PATH): alerts whose bell row the sidecar writes itself. On HA the rule
# EndpointActivityWipePending fires for the same event as the sidecar's endpoint_activity:wipe_overdue row:
# Alertmanager still pages it, the bell keeps one row (the sidecar's, which is also there on the Community boxes,
# whose Prometheus does not load the rule). Not listed as firing, so an earlier row of it is resolved.
SIDECAR_BELL_ALERTS = frozenset({"EndpointActivityWipePending"})


def _without_sidecar_bell_alerts(alerts: Any) -> list[Any]:
    """Alertmanager's alerts less those in ``SIDECAR_BELL_ALERTS`` (``sync_alertmanager``)."""
    return [a for a in alerts if str((a.get("labels") or {}).get("alertname") or "") not in SIDECAR_BELL_ALERTS]

# W11 (b): EdgePolicySnapshotStale (alert-rules.yml), the gateways' policy not built or re-checked.
# Kept at the end of the file so the line cites above stay valid.
GUIDANCE["EdgePolicySnapshotStale"] = (
    "The gateways' policy has not been checked for 15 minutes",
    "The appliance rebuilds or re-checks the gateways' policy every 10 minutes, and that has stopped, or the "
    "appliance cannot read when it last did. New allow and block changes may not reach the gateways, and once the "
    "gateways' sign-in to the appliance runs out, sites they must check with the appliance are blocked. Open "
    "System › Service status and check that the appliance's services and its database are running. If they are "
    "and this stays open, ask Amastan support (on Community, the community portal).",
)
