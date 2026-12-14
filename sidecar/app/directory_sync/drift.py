"""Compare live AD inventory under selected OUs against the saved snapshot."""

from __future__ import annotations

from collections.abc import Iterable

from .models import DriftReport, InventoryRecord


def compute_drift(
    snapshot: Iterable[InventoryRecord],
    live: Iterable[InventoryRecord],
) -> DriftReport:
    """Return added/removed counts. Identity is objectGUID (kind+name fallback)."""
    snap_users: set[str] = set()
    snap_computers: set[str] = set()
    live_users: set[str] = set()
    live_computers: set[str] = set()
    for rec in snapshot:
        key = rec.identity_key()
        if rec.kind == "computer":
            snap_computers.add(key)
        else:
            snap_users.add(key)
    for rec in live:
        key = rec.identity_key()
        if rec.kind == "computer":
            live_computers.add(key)
        else:
            live_users.add(key)
    added_users = len(live_users - snap_users)
    removed_users = len(snap_users - live_users)
    added_computers = len(live_computers - snap_computers)
    removed_computers = len(snap_computers - live_computers)
    return DriftReport(
        added=added_users + added_computers,
        removed=removed_users + removed_computers,
        added_users=added_users,
        removed_users=removed_users,
        added_computers=added_computers,
        removed_computers=removed_computers,
    )
