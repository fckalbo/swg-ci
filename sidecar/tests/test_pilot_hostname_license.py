"""Unit tests for pilot hostname matching and license view helpers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sidecar.app.licensing.schema import LicenseContext, LicenseStatus
from sidecar.app.pilot.hostname_match import index_endpoints_by_hostname, normalize_hostname
from sidecar.app.pilot.license_view import enrich_endpoint, endpoint_consumes_seat


def test_normalize_hostname_strips_domain() -> None:
    assert normalize_hostname("WINVM01.swg.local") == "winvm01"
    assert normalize_hostname("  WinVM02  ") == "winvm02"


def test_index_endpoints_by_hostname() -> None:
    eps = [{"hostname": "WINVM01.swg.local", "device_id": "a"}]
    idx = index_endpoints_by_hostname(eps)
    assert idx["winvm01"]["device_id"] == "a"


def test_endpoint_consumes_seat() -> None:
    now = datetime.now(tz=UTC)
    stale = now - timedelta(days=40)
    assert endpoint_consumes_seat(
        {"status": "active", "last_heartbeat": now},
        stale_cutoff=stale,
    )
    assert not endpoint_consumes_seat(
        {"status": "revoked", "last_heartbeat": now},
        stale_cutoff=stale,
    )
    assert not endpoint_consumes_seat(
        {"status": "replaced", "last_heartbeat": now},
        stale_cutoff=stale,
    )


def test_enrich_endpoint_license_valid() -> None:
    now = datetime.now(tz=UTC)
    ctx = LicenseContext(status=LicenseStatus.ACTIVE, payload=None, message="")
    row = enrich_endpoint(
        {"status": "active", "last_heartbeat": now, "seat_license_valid": True},
        ctx,
        stale_cutoff=now - timedelta(days=1),
    )
    assert row["license_valid"] is True
    assert row["seat_counts_toward_limit"] is True


def test_computers_dn_from_users_dn() -> None:
    from sidecar.app.admin_keycloak_ldap import cn_computers_dn_from_users_dn, computers_dn_from_users_dn

    users = "OU=Users,OU=SWG-Lab,DC=swg,DC=local"
    assert computers_dn_from_users_dn(users) == "OU=Computers,OU=SWG-Lab,DC=swg,DC=local"
    assert cn_computers_dn_from_users_dn(users) == "CN=Computers,DC=swg,DC=local"
