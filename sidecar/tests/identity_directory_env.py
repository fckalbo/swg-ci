"""W11 M6: a directory member index in this worker's memory, for the identity-rule tests.

Built by s3's own code (``member_index.build_index_doc``, ``encode_index`` / ``decode_index``, ``MemberIndex``), so a
test holds the index a sync would have published, with no Redis and no directory server. ``load_directory`` puts it
in the process cache with ``monkeypatch.setitem`` (put back after the test).
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

import pytest

from sidecar.app.directory_sync.models import DirectoryGroupRecord, InventoryRecord, InventorySnapshot
from sidecar.app.identity import member_index as mi

STAFF = "OU=Staff,DC=corp,DC=example"
GROUPS_OU = "OU=Groups,DC=corp,DC=example"
_sids = iter(range(900_000, 10**7))  # never the explicit SIDs of a test


def iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def person(guid: str, sam: str, *, disabled: bool = False) -> InventoryRecord:
    return InventoryRecord(object_guid=guid, kind="user", name=sam, ou_dn=STAFF, last_seen="t", samaccountname=sam,
                           disabled=disabled)


def group(guid: str, name: str, *, members: Iterable[str] = (), sid: str | None = None, truncated: bool = False,
          read_at: datetime | None = None, deleted: str | None = None) -> DirectoryGroupRecord:
    """One group as the directory sync mirrors it. ``guid`` "" is a group the directory gave without an objectGUID
    (s3 then keys it by its SID). ``read_at`` is the group's own last good read (now by default)."""
    users = list(members)
    return DirectoryGroupRecord(
        object_guid=guid, sid=sid or f"S-1-5-21-1-2-3-{next(_sids)}", dn=f"CN={name},{GROUPS_OU}", cn=name,
        member_dns=[], member_user_guids=users, member_count=len(users), truncated=truncated,
        deleted_in_ad_at=deleted, synced_at=iso(read_at or datetime.now(UTC)),
    )


def load_directory(monkeypatch: pytest.MonkeyPatch, groups: Iterable[DirectoryGroupRecord],
                   people: Iterable[InventoryRecord] = (), *, tenant: str = "global", generation: int = 1,
                   synced_at: datetime | None = None) -> mi.MemberIndex:
    """Publish ``groups`` and ``people`` as this worker's member index for ``tenant`` (fresh unless ``synced_at``)."""
    when = iso(synced_at or datetime.now(UTC))
    snapshot = InventorySnapshot(users=list(people), synced_at=when, selected_ou_dns=[STAFF])
    doc = mi.build_index_doc(tenant, snapshot, list(groups), generation=generation, built_at=when)
    index = mi.MemberIndex.from_doc(mi.decode_index(mi.encode_index(doc)))
    monkeypatch.setitem(mi._cache, tenant, index)
    return index


def no_directory(monkeypatch: pytest.MonkeyPatch, tenant: str = "global") -> None:
    """No index loaded on this worker for ``tenant`` (nothing imported yet, or Redis down at start-up)."""
    if tenant in mi._cache:
        monkeypatch.delitem(mi._cache, tenant)


def stale(hours: int = 48) -> datetime:
    return datetime.now(UTC) - timedelta(hours=hours)
