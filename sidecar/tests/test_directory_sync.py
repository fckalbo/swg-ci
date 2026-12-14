"""Scoped unit tests for OU import policy, tree parse, drift, and catalog ids."""

from __future__ import annotations

import uuid

import pytest

from sidecar.app.directory_sync.drift import compute_drift
from sidecar.app.directory_sync.ldap_browse import build_ou_tree, format_object_guid, parent_of_dn
from sidecar.app.directory_sync.models import (
    InventoryRecord,
    PolicyValidationError,
    validate_selected_ous,
)
from sidecar.app.notifications.catalog import EVENT_CATALOG, get_entry, render_summary


def test_ou_tree_parse_keeps_sibling_sites_independent() -> None:
    tree = build_ou_tree(
        [
            {"dn": "OU=Amastan-Lab,DC=corp,DC=amastan,DC=local", "name": "Amastan-Lab"},
            {"dn": "OU=Users,OU=Amastan-Lab,DC=corp,DC=amastan,DC=local", "name": "Users"},
            {"dn": "OU=Computers,OU=Amastan-Lab,DC=corp,DC=amastan,DC=local", "name": "Computers"},
            {"dn": "OU=Paris,OU=Sites,DC=corp,DC=amastan,DC=local", "name": "Paris"},
            {"dn": "OU=Sites,DC=corp,DC=amastan,DC=local", "name": "Sites"},
        ]
    )
    names = {node.name: node for node in tree}
    assert "Amastan-Lab" in names
    assert "Sites" in names
    lab_children = {c.name for c in names["Amastan-Lab"].children}
    assert lab_children == {"Users", "Computers"}
    site_children = {c.name for c in names["Sites"].children}
    assert site_children == {"Paris"}
    assert parent_of_dn("OU=Paris,OU=Sites,DC=corp,DC=amastan,DC=local") == "OU=Sites,DC=corp,DC=amastan,DC=local"


def test_policy_rejects_empty_dn() -> None:
    with pytest.raises(PolicyValidationError, match="empty DN"):
        validate_selected_ous(["OU=Users,DC=corp,DC=local", "  "])


def test_policy_rejects_bind_dn_as_ou() -> None:
    bind = "CN=Administrator,CN=Users,DC=corp,DC=amastan,DC=local"
    with pytest.raises(PolicyValidationError, match="bind DN"):
        validate_selected_ous([bind], bind_dn=bind)


def test_policy_dedupes_and_keeps_valid_ous() -> None:
    cleaned = validate_selected_ous(
        [
            "OU=Paris,DC=corp,DC=amastan,DC=local",
            "ou=Paris,DC=corp,DC=amastan,DC=local",
            "OU=Users,OU=Amastan-Lab,DC=corp,DC=amastan,DC=local",
        ],
        bind_dn="CN=Administrator,CN=Users,DC=corp,DC=amastan,DC=local",
    )
    assert cleaned == [
        "OU=Paris,DC=corp,DC=amastan,DC=local",
        "OU=Users,OU=Amastan-Lab,DC=corp,DC=amastan,DC=local",
    ]


def _rec(kind: str, guid: str, name: str) -> InventoryRecord:
    return InventoryRecord(object_guid=guid, kind=kind, name=name, ou_dn="OU=Lab,DC=x", last_seen="t")


def test_drift_added_removed_math() -> None:
    snapshot = [
        _rec("user", "u1", "alice"),
        _rec("user", "u2", "bob"),
        _rec("computer", "c1", "WIN11-01"),
    ]
    live = [
        _rec("user", "u2", "bob"),
        _rec("user", "u3", "cara"),
        _rec("computer", "c1", "WIN11-01"),
        _rec("computer", "c2", "DC01"),
    ]
    report = compute_drift(snapshot, live)
    assert report.added_users == 1
    assert report.removed_users == 1
    assert report.added_computers == 1
    assert report.removed_computers == 0
    assert report.added == 2
    assert report.removed == 1


def test_drift_empty_snapshot_counts_all_live_as_added() -> None:
    live = [_rec("user", "u1", "alice"), _rec("computer", "c1", "WIN11-01")]
    report = compute_drift([], live)
    assert report.added == 2
    assert report.removed == 0


def test_format_object_guid_bytes_le() -> None:
    guid = uuid.UUID("080badf0-e841-43be-aa19-ece8da61090a")
    assert format_object_guid(guid.bytes_le) == str(guid)
    assert format_object_guid(guid) == str(guid)


def test_catalog_unknown_id_still_rejected() -> None:
    with pytest.raises(KeyError):
        get_entry("not.a.real.event")


def test_catalog_new_identity_ids_registered() -> None:
    assert "identity.directory_drift" in EVENT_CATALOG
    assert "identity.sync_failed" in EVENT_CATALOG
    assert render_summary("identity.directory_drift", {"added": 2, "removed": 1}) == (
        "Directory inventory drifted: 2 added, 1 removed"
    )
    assert render_summary("identity.sync_failed", {"detail": "bind failed"}) == (
        "Directory sync failed: bind failed"
    )

