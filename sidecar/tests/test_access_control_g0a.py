"""G0a / A0a Access Control unit tests — no live LDAP."""

from __future__ import annotations

from sidecar.app.access.models import AccessGrant, Decision, GroupRef, SystemRef
from sidecar.app.directory_sync.ldap_browse import format_object_sid
from sidecar.app.directory_sync.models import MEMBER_CAP, DirectoryGroupRecord, SyncPolicy  # noqa: I001


def test_include_groups_defaults_false():
    p = SyncPolicy.from_dict({})
    assert p.include_groups is False
    assert p.to_dict()["include_groups"] is False


def test_member_cap_constant():
    assert MEMBER_CAP == 5000


def test_format_object_sid_binary():
    # S-1-5-21-1-2-3 — revision 1, authority 5, three subauths
    raw = bytes(
        [
            1,
            3,
            0,
            0,
            0,
            0,
            0,
            5,
            1,
            0,
            0,
            0,
            2,
            0,
            0,
            0,
            3,
            0,
            0,
            0,
        ]
    )
    sid = format_object_sid(raw)
    assert sid.startswith("S-1-5-")


def test_directory_group_truncated_flag():
    g = DirectoryGroupRecord(
        object_guid="a",
        sid="S-1-5-21-1",
        dn="CN=SG-HR,DC=corp",
        cn="SG-HR",
        member_count=6000,
        truncated=True,
    )
    d = g.to_dict()
    assert d["truncated"] is True
    assert DirectoryGroupRecord.from_dict(d).sid == "S-1-5-21-1"


def test_grant_effect_only_allow():
    g = AccessGrant.from_dict(
        {
            "grant_id": "g1",
            "group_ref": {"kind": "ad", "id": "S-1"},
            "system_ref": {"kind": "private_app", "id": "hr"},
            "effect": "deny",
        }
    )
    assert g.effect == "allow"


def test_decision_typed():
    d = Decision(subjects=["alice"], resource="private_app:hr", effect="allow", grant_ids=["g1"])
    assert d.to_dict()["subjects"] == ["alice"]


def test_group_system_ref_roundtrip():
    assert GroupRef.from_dict({"kind": "local", "id": "lg_1"}).kind == "local"
    assert SystemRef.from_dict({"kind": "casb_app", "id": "workday"}).kind == "casb_app"


def test_half_status_includes_metadata_only():
    from sidecar.app.access.models import HalfStatus
    from typing import get_args

    assert "metadata_only" in get_args(HalfStatus)


def test_casb_host_match_and_grant_eligible():
    from sidecar.app.m3.casb import _host_match, _user_grant_eligible

    assert _host_match("example.com", "app.example.com")
    assert _host_match("example.com", "example.com")
    assert not _host_match("evil.com", "example.com")
    assert _user_grant_eligible({"access_allow_derived": False}, "a") is None
    assert _user_grant_eligible(
        {"access_allow_derived": True, "access_allow_users": ["Alice@Corp"]}, "alice@corp"
    )
    assert (
        _user_grant_eligible(
            {"access_allow_derived": True, "access_allow_users": ["alice"]}, "bob"
        )
        is False
    )


def test_ops_brief_in_catalog():
    from sidecar.app.reporting.catalog import get_report, list_catalog

    assert get_report("ops_brief")
    assert "html" in get_report("ops_brief")["formats"]
    assert "csv" not in get_report("ops_brief")["formats"]
    assert any(r["report_id"] == "ops_brief" for r in list_catalog())


def test_scheduler_uses_report_tz(monkeypatch):
    from datetime import UTC, datetime

    from sidecar.app.reporting import scheduler as sch

    monkeypatch.setattr(sch.config, "REPORT_TZ", "UTC")
    now = datetime(2026, 10, 30, 8, 0, tzinfo=UTC)
    assert sch.due_now({"cadence": "daily", "local_time": "08:00"}, now)
    assert not sch.due_now({"cadence": "daily", "local_time": "09:00"}, now)
