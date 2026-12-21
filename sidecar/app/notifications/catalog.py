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
