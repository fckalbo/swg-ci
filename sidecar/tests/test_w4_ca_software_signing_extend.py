"""W4-CA: trust / trust-next signed messages extend for interception without a new kind."""

from __future__ import annotations

import inspect

from sidecar.app.pilot import software_signing as sw


def test_trust_next_message_accepts_interception_ca_pem() -> None:
    params = inspect.signature(sw.trust_next_message).parameters
    assert len(params) >= 2 or "interception" in str(params), (
        "trust_next_message must accept an optional interception_ca_pem "
        "(same swg-agent-trust-next-v1 channel)"
    )
    both = sw.trust_next_message("P", "I")
    assert b"interception_ca_pem" in both
    assert b"swg-agent-trust-next-v1" in both
    assert sw.trust_next_message("P") != both


def test_trust_message_accepts_interception_ca_pem() -> None:
    params = inspect.signature(sw.trust_message).parameters
    assert len(params) >= 2 or "interception" in str(params), (
        "trust_message must accept an optional interception_ca_pem for split CAs"
    )
    both = sw.trust_message("P", "I")
    assert b"interception_ca_pem" in both
    assert sw.trust_message("P") != both


def test_staged_interception_helper_exists() -> None:
    from sidecar.app import certificates

    assert hasattr(certificates, "staged_interception_ca_for_agents"), (
        "certificates.staged_interception_ca_for_agents must exist for dual-CA staging"
    )
