"""W7 integration item 12 (merge gap W11 slice 3 x W7 AS-1): a picked-group member keeps their objectSid.

W11 slice 3 reads people outside the selected OUs through a picked group (``source="picked_group"``). W7 AS-1
matches endpoint-activity group members by SID, so a member read without ``objectSid`` is never matched: it
fails closed, but it is a silent miss. The in-chain read now asks for ``objectSid`` and the record keeps it;
a member whose entry has none gets ``""`` (as for OU people). Same ldap3 stand-in and sync as the W11 Q3 tests.
"""

from __future__ import annotations

import pytest

from sidecar.app.directory_sync import store as dir_store
from sidecar.tests.test_w8_s3_round2 import EXTERNAL, _people, _sync, ad  # noqa: F401 - ad: fixture

DAVE_SID = "S-1-5-21-1-2-3-2105"
# The binary form AD hands ldap3: revision 1, 5 sub-authorities, authority 5 (NT), sub-authorities little-endian.
DAVE_SID_BYTES = bytes([1, 5]) + (5).to_bytes(6, "big") + b"".join(
    n.to_bytes(4, "little") for n in (21, 1, 2, 3, 2105)
)


def _dave(ad) -> dict:  # noqa: F811
    (entry,) = [e for e in ad["dir"].entries_db if e["dn"] == f"CN=dave,{EXTERNAL}"]
    return entry


def _in_chain_attributes(ad) -> list[str]:  # noqa: F811
    (chain,) = [c for c in ad["dir"].calls if c["kind"] == "picked_group_members"]
    return chain["attributes"]


@pytest.mark.asyncio
async def test_a_picked_group_member_keeps_their_object_sid(ad) -> None:  # noqa: F811
    _dave(ad)["attrs"]["objectSid"] = DAVE_SID_BYTES
    await _sync()
    dave = _people()["u-dave"]
    assert dave.source == "picked_group"  # read through the pick, outside the selected OUs
    assert dave.sid == DAVE_SID
    row = next(u for u in dir_store._memory_snapshot["global"]["users"] if u["object_guid"] == "u-dave")
    assert row["sid"] == DAVE_SID
    assert "objectSid" in _in_chain_attributes(ad)


@pytest.mark.asyncio
async def test_a_picked_group_member_without_object_sid_gets_an_empty_sid(ad) -> None:  # noqa: F811
    assert "objectSid" not in _dave(ad)["attrs"]
    await _sync()
    dave = _people()["u-dave"]
    assert dave.source == "picked_group"
    assert dave.sid == ""
    assert "objectSid" in _in_chain_attributes(ad)
