"""Small event catalog. Register new ids here only — do not invent 50 types."""

from __future__ import annotations

from dataclasses import dataclass

from .types import Domain, Severity


@dataclass(frozen=True)
class CatalogEntry:
    domain: Domain
    default_severity: Severity
    summary_template: str


EVENT_CATALOG: dict[str, CatalogEntry] = {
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
    "rbi.unavailable": CatalogEntry(
        domain=Domain.RBI,
        default_severity=Severity.WARNING,
        summary_template="Remote browser isolation is unavailable",
    ),
    "endpoint.unreachable": CatalogEntry(
        domain=Domain.ENDPOINTS,
        default_severity=Severity.WARNING,
        summary_template="Windows endpoint unreachable: {detail}",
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


def get_entry(event_id: str) -> CatalogEntry:
    try:
        return EVENT_CATALOG[event_id]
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
