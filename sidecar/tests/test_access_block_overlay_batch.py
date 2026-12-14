"""Access P1 leftovers: block effect, dry-run overlay, batch shape."""

from __future__ import annotations

from sidecar.app.access.compile import _apply_grant_overlay, _users_by_kind
from sidecar.app.access.models import AccessGrant, Decision, Effect


def test_access_grant_parses_block_effect():
    g = AccessGrant.from_dict(
        {
            "grant_id": "g1",
            "group_ref": {"kind": "local", "id": "lg"},
            "system_ref": {"kind": "private_app", "id": "wiki"},
            "effect": "block",
        }
    )
    assert g.effect == "block"


def test_access_grant_unknown_effect_coerces_allow():
    g = AccessGrant.from_dict(
        {
            "grant_id": "g1",
            "group_ref": {"kind": "local", "id": "lg"},
            "system_ref": {"kind": "private_app", "id": "wiki"},
            "effect": "deny",
        }
    )
    assert g.effect == "allow"


def test_users_by_kind_block_subtracts_from_allow():
    decisions = [
        Decision(
            subjects=["alice", "bob"],
            resource="private_app:wiki",
            effect="allow",
            system_kind="private_app",
            system_id="wiki",
        ),
        Decision(
            subjects=["bob"],
            resource="private_app:wiki",
            effect="block",
            system_kind="private_app",
            system_id="wiki",
        ),
    ]
    out = _users_by_kind(decisions, "private_app")
    assert out["wiki"] == {"alice"}


def test_apply_grant_overlay_revokes_and_upserts():
    base = [
        AccessGrant.from_dict(
            {
                "grant_id": "g1",
                "group_ref": {"kind": "local", "id": "lg"},
                "system_ref": {"kind": "private_app", "id": "wiki"},
                "effect": "allow",
                "enabled": True,
            }
        )
    ]
    overlaid = _apply_grant_overlay(
        base,
        revoke_grant_ids=["g1"],
        upserts=[
            {
                "grant_id": "g2",
                "group_ref": {"kind": "local", "id": "lg"},
                "system_ref": {"kind": "private_app", "id": "wiki"},
                "effect": "block",
                "enabled": True,
            }
        ],
    )
    assert len(overlaid) == 1
    assert overlaid[0].grant_id == "g2"
    assert overlaid[0].effect == "block"


def test_effect_literal_includes_block():
    # typing smoke — Effect accepts block
    e: Effect = "block"
    assert e == "block"
