"""Small event catalog. Register new ids here only — do not invent 50 types."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from .types import Domain, Severity


@dataclass(frozen=True)
class CatalogEntry:
    domain: Domain
    default_severity: Severity
    summary_template: str


# programme/r1.1.0 @ ea79bd13 surface (SSO off). Kerberos is SSO-gated below.
_EVENT_CATALOG_CORE: dict[str, CatalogEntry] = {
    "cert.leaf_expiring": CatalogEntry(
        domain=Domain.CERTIFICATES,
        default_severity=Severity.WARNING,
        summary_template="TLS leaf certificate expiring soon ({days_to_expiry} days)",
    ),
    "cert.leaf_critical": CatalogEntry(
        domain=Domain.CERTIFICATES,
        default_severity=Severity.CRITICAL,
        summary_template="TLS leaf certificate expiry critical ({days_to_expiry} days)",
    ),
    # W2-PF7 round 3: the certificate manager exports -1 when it cannot read the inspection leaf.
    "cert.leaf_unreadable": CatalogEntry(
        domain=Domain.CERTIFICATES,
        default_severity=Severity.CRITICAL,
        summary_template="TLS inspection certificate missing or unreadable",
    ),
    "dataplane.envoy_not_ready": CatalogEntry(
        domain=Domain.DATAPLANE,
        default_severity=Severity.CRITICAL,
        summary_template="Envoy dataplane is not ready",
    ),
    "identity.ldap_unreachable": CatalogEntry(
        domain=Domain.IDENTITY,
        default_severity=Severity.WARNING,
        summary_template="LDAP last_test failed: {detail}",
    ),
    "identity.directory_drift": CatalogEntry(
        domain=Domain.IDENTITY,
        default_severity=Severity.WARNING,
        summary_template="Directory inventory drifted: {added} added, {removed} removed",
    ),
    "identity.sync_failed": CatalogEntry(
        domain=Domain.IDENTITY,
        default_severity=Severity.WARNING,
        summary_template="Directory sync failed: {detail}",
    ),
    "identity.sync_held": CatalogEntry(
        domain=Domain.IDENTITY,
        default_severity=Severity.WARNING,
        summary_template="Directory sync held: it would remove {removed_users} of {previous_users} users",
    ),
    # W11 slice 3 round 3: the group read failed; the sync kept the previous group list, or (round 3b)
    # there was none yet. The sync sends the summary that says which.
    "identity.groups_kept_previous": CatalogEntry(
        domain=Domain.IDENTITY,
        default_severity=Severity.WARNING,
        summary_template="Directory groups not updated ({groups_error_code})",
    ),
    # W11 slice 3 round 3b: a group's own last good read is older than max_stale_hours (allows off).
    "identity.groups_stale": CatalogEntry(
        domain=Domain.IDENTITY,
        default_severity=Severity.WARNING,
        summary_template="Directory groups out of date: {groups_stale} not read in the last {max_stale_hours} h",
    ),
    # W11 slice 3 round 4 (CTO RULING W11 S3 F6 DIRECTORY ENVELOPE): above 10,000 people, 2,000 groups,
    # 500,000 memberships or 8 MB, nothing new is published; the last good index stays (allows go stale).
    "identity.directory_over_envelope": CatalogEntry(
        domain=Domain.IDENTITY,
        default_severity=Severity.WARNING,
        summary_template=(
            "Directory too large for this appliance: {people} people, {groups} groups, {memberships} memberships, {bytes} bytes"
        ),
    ),
    # W11 slice 3 round 5: no group index could be built from readable inputs, or none readable exists
    # (``reason``: member_index.NOT_LOADED_REASONS). Closed by the next publish.
    "identity.group_index_not_loaded": CatalogEntry(
        domain=Domain.IDENTITY,
        default_severity=Severity.WARNING,
        summary_template="Directory group index not loaded ({reason})",
    ),
    "rbi.unavailable": CatalogEntry(
        domain=Domain.RBI,
        default_severity=Severity.WARNING,
        summary_template="Remote browser isolation is unavailable",
    ),
    "endpoint.unreachable": CatalogEntry(
        domain=Domain.ENDPOINTS,
        default_severity=Severity.WARNING,
        summary_template="PC unreachable: {detail}",  # W7-LINUX: Windows or Linux, named in the detail
    ),
    "system.selftest_failed": CatalogEntry(
        domain=Domain.SYSTEM,
        default_severity=Severity.CRITICAL,
        summary_template="Appliance self-test has failing checks ({fail_count} FAIL)",
    ),
    # W4-OBS C18: NIC link for management / data role interfaces (host-agent probe).
    "network.management_link_down": CatalogEntry(
        domain=Domain.SYSTEM,
        default_severity=Severity.CRITICAL,
        summary_template="Management network link is down ({interface})",
    ),
    "network.data_link_down": CatalogEntry(
        domain=Domain.SYSTEM,
        default_severity=Severity.CRITICAL,
        summary_template="Data network link is down ({interface})",
    ),
    "network.management_link_up": CatalogEntry(
        domain=Domain.SYSTEM,
        default_severity=Severity.INFO,
        summary_template="Management network link is up ({interface})",
    ),
    "network.data_link_up": CatalogEntry(
        domain=Domain.SYSTEM,
        default_severity=Severity.INFO,
        summary_template="Data network link is up ({interface})",
    ),
}

# W9 Goblin hold bell (RULINGS (CTO) W9 GOBLIN HOLD DESIGN NOTE): the rbi.unavailable summary when the probe
# fails and amastan-stack-up recorded a Goblin hold (rbi/goblin_hold.py). Same event id, severity and routing.
# It says a hold was recorded, then the steps: never that the hold is the cause now.
# FINDING W9-HOLD-STEPS-NO-SHELL / RULING 1: a shipped box gives the customer no shell. {admin_steps} is what a
# customer can do; the commands ({support_steps}, from the hold file) come only after this plain label (the
# tty1 console's menu 4 is "Support access": appliance-cli/internal/console/menu.go).
GOBLIN_HOLD_SUPPORT_LABEL = "For Amastan support (support access, console menu 4): "
RBI_UNAVAILABLE_HOLD_RECORDED_SUMMARY = (
    "Remote browser isolation is unavailable. A hold was recorded at {since} when the appliance started its "
    "services. To fix: {admin_steps}. " + GOBLIN_HOLD_SUPPORT_LABEL + "{support_steps}"
)
# RULING (CTO) W9 HOLD-BELL OWN_STOP: the hold could not stop this appliance's own Goblin, so the old one may
# still run (shown even while the probe passes). The hold file's steps say how it is stopped.
RBI_UNAVAILABLE_HOLD_STOP_FAILED_SUMMARY = (
    "A hold was recorded at {since}, but the old safe browser could not be stopped and may still be running. "
    "To fix: {admin_steps}. " + GOBLIN_HOLD_SUPPORT_LABEL + "{support_steps}"
)

_EVENT_CATALOG_SSO: dict[str, CatalogEntry] = {
    "identity.kerberos_unhealthy": CatalogEntry(
        domain=Domain.IDENTITY,
        default_severity=Severity.WARNING,
        summary_template="Windows login (Kerberos) not working: {detail}",
    ),
    # LABA-11: background check (directory_sync/reachability.py). A System item, so it reaches chat:
    # every AD user's company sign-in fails while the directory does not answer.
    "system.directory_unreachable": CatalogEntry(
        domain=Domain.SYSTEM,
        default_severity=Severity.WARNING,
        summary_template="Company directory (AD / LDAP) not answering: {detail}",
    ),
}


def build_event_catalog(*, sso_enabled: bool | None = None) -> dict[str, CatalogEntry]:
    """Active catalog. SSO off matches programme/r1.1.0 @ ea79bd13; SSO on adds Kerberos."""
    if sso_enabled is None:
        from .. import config

        sso_enabled = bool(config.SWG_SSO_ENABLED)
    out = dict(_EVENT_CATALOG_CORE)
    if sso_enabled:
        out.update(_EVENT_CATALOG_SSO)
    return out


class _EventCatalogView(Mapping[str, CatalogEntry]):
    """Mapping view so ``EVENT_CATALOG`` stays SSO-aware without a static stale dict."""

    def __getitem__(self, key: str) -> CatalogEntry:
        return build_event_catalog()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(build_event_catalog())

    def __len__(self) -> int:
        return len(build_event_catalog())

    def keys(self):  # type: ignore[override]
        return build_event_catalog().keys()

    def items(self):  # type: ignore[override]
        return build_event_catalog().items()

    def values(self):  # type: ignore[override]
        return build_event_catalog().values()

    def get(self, key: str, default: Any = None) -> Any:  # type: ignore[override]
        return build_event_catalog().get(key, default)

    def __contains__(self, key: object) -> bool:
        return key in build_event_catalog()


EVENT_CATALOG: Mapping[str, CatalogEntry] = _EventCatalogView()


def get_entry(event_id: str) -> CatalogEntry:
    try:
        return build_event_catalog()[event_id]
    except KeyError as exc:
        raise KeyError(f"unknown notification event_id: {event_id}") from exc


def render_summary(event_id: str, fields: dict) -> str:
    entry = get_entry(event_id)
    try:
        return entry.summary_template.format_map(_SafeMap(fields))
    except Exception:
        return entry.summary_template


class _SafeMap(dict):
    def __missing__(self, key: str) -> str:
        return "?"
