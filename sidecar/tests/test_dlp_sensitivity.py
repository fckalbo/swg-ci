"""Sensitivity engine + policy matrix unit tests."""

from __future__ import annotations

from sidecar.app.dlp.policy import action_for, default_policy
from sidecar.app.dlp.sensitivity import classify_sensitivity


def test_label_wins_over_path() -> None:
    r = classify_sensitivity(label="Restricted", path="/public/readme.txt")
    assert r.sensitivity_class == "Restricted"
    assert any(s.startswith("label:") for s in r.signals)


def test_company_marker_confidential() -> None:
    r = classify_sensitivity(
        text="Header: CONFIDENTIAL — ACME INTERNAL",
        markers=["CONFIDENTIAL"],
    )
    assert r.sensitivity_class == "Confidential"


def test_pattern_restricted_key() -> None:
    r = classify_sensitivity(signature_ids=["OPENSSH_PRIVATE_KEY"])
    assert r.sensitivity_class == "Restricted"


def test_policy_matrix_actions() -> None:
    pol = default_policy("t-acme")
    assert action_for(pol, sensitivity_class="Public", channel="web") == "allow"
    assert action_for(pol, sensitivity_class="Restricted", channel="endpoint") == "block"
    assert action_for(pol, sensitivity_class="Confidential", channel="endpoint") == "justify"
    assert pol["channels"]["usb"] == "block_override"
    assert isinstance(pol.get("device_groups"), dict)


def test_device_group_overlay_channels() -> None:
    from sidecar.app.pilot.desired_state import _device_group_overlay

    pol = default_policy("t-acme")
    pol["device_groups"] = {
        "finance": {"channels": {"usb": "block", "clipboard": "block"}},
    }
    overlay = _device_group_overlay(pol, {"device_group": "finance", "ad_groups": ["finance"]})
    assert overlay["channels"]["usb"] == "block"
    assert overlay["channels"]["clipboard"] == "block"
    assert "finance" in overlay["applied_groups"]
