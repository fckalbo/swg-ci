"""W2-J: surface audit-trail states and related appliance warnings in plain words."""

from __future__ import annotations

import pytest

from sidecar.app.notifications import inbox


AUDIT_STATES = (
    "empty",
    "unsigned",
    "key_missing",
    "intact",
    "head_lagging",
    "tampered",
    "other_key",
    "incomplete",
)

# From W2-G rereview3 truth table: which raise the Health banner.
BANNER_STATES = {
    "empty": False,
    "unsigned": True,
    "key_missing": True,
    "intact": False,
    "head_lagging": True,
    "tampered": True,
    "other_key": True,
    "incomplete": True,
}


@pytest.mark.parametrize("status", AUDIT_STATES)
def test_audit_trail_guidance_covers_every_state(status: str) -> None:
    title, todo = inbox.audit_trail_guidance(status)
    assert title, status
    assert todo, status
    # Never invent product claims beyond detect-and-alert for DLP / prevention.
    blob = f"{title} {todo}".lower()
    assert "prevent" not in blob
    assert "blocked" not in blob or status == "tampered"


@pytest.mark.parametrize("status,raises", list(BANNER_STATES.items()))
def test_audit_trail_banner_policy(status: str, raises: bool) -> None:
    assert inbox.audit_trail_raises_banner(status) is raises


def test_unsigned_guidance_names_no_signing_key() -> None:
    title, todo = inbox.audit_trail_guidance("unsigned")
    assert "not signed" in title.lower() or "unsigned" in title.lower()
    assert "key" in todo.lower()


def test_other_key_and_signing_stopped_guidance() -> None:
    title, todo = inbox.audit_trail_guidance("other_key")
    assert "another key" in f"{title} {todo}".lower() or "other key" in f"{title} {todo}".lower()
    title2, todo2 = inbox.audit_trail_guidance("key_missing")
    assert "signing" in f"{title2} {todo2}".lower() or "key" in f"{title2} {todo2}".lower()


def test_envoy_certs_incomplete_guidance() -> None:
    title, todo = inbox.GUIDANCE["cert.envoy_incomplete"]
    assert "envoy" in title.lower() or "certificate" in title.lower()
    assert todo


def test_intranet_not_applied_guidance() -> None:
    title, todo = inbox.GUIDANCE["network.intranet_not_applied"]
    assert "intranet" in title.lower()
    assert "overlap" in todo.lower() or "network" in todo.lower()


def test_auth_totp_enrolled_guidance_kept() -> None:
    """Admin-accounts task publishes auth.totp_enrolled — keep guidance for merge."""
    title, todo = inbox.GUIDANCE["auth.totp_enrolled"]
    blob = title.lower()
    assert (
        "two-step" in blob
        or "second-step" in blob
        or "second step" in blob
        or "totp" in blob
    )
    assert todo
