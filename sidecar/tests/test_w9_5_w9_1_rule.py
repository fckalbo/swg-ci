"""W9-5 after W9-1 (CTO ruling): one address rule, and the management egress as the way out.

- One address rule: ``egress_pin`` takes its verdict from W9-1's ``siem_forwarder._refused_reason``
  and ``_own_address_kind`` (not a copy): patch them and its verdict follows. W9-5 keeps one stricter
  step: an empty ``SWG_MGMT_IP`` / ``SWG_DATA_IP`` sends nothing (test_w9_5_egress_pin.py).
- The mail engine joins W9-1's overlay with its network only, as Keycloak: only the exporter reads
  the egress state (W9-1's test). So the mail engine has no application gate and never reads that
  state; a closed egress is dropped by the host firewall (design §1.5, open question Q16).
"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MGMT, DATA = "192.0.2.10", "192.0.2.11"


@pytest.fixture(autouse=True)
def _planes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SWG_MGMT_IP", MGMT)
    monkeypatch.setenv("SWG_DATA_IP", DATA)


@pytest.mark.parametrize("addr", [MGMT, DATA, "::ffff:192.0.2.11", "127.0.0.1", "169.254.169.254", "::1"])
def test_w9_1s_rule_refuses(addr: str) -> None:
    from sidecar.app.mail_engine import egress_pin

    assert egress_pin.refused_reason(addr)


@pytest.mark.parametrize("addr", ["10.20.0.25", "203.0.113.20"])
def test_w9_1s_rule_allows(addr: str) -> None:
    from sidecar.app.mail_engine import egress_pin

    assert egress_pin.refused_reason(addr) is None


def test_the_verdict_is_w9_1s_functions_not_a_copy(monkeypatch) -> None:
    from sidecar.app.mail_engine import egress_pin
    from sidecar.app.workers import siem_forwarder

    monkeypatch.setattr(siem_forwarder, "_own_address_kind", lambda _a: None)
    assert egress_pin.refused_reason(DATA) is None, "egress_pin keeps its own copy of the own-address rule"
    monkeypatch.setattr(siem_forwarder, "_refused_reason", lambda _a: "a fixture")
    assert egress_pin.refused_reason("10.20.0.25") == "a fixture"


def test_the_mail_engine_never_reads_the_egress_state() -> None:
    """Only the exporter reads it (W9-1); the mail engine relies on the host firewall's drop."""
    for rel in ("sidecar/app/mail_engine/egress_pin.py", "sidecar/app/mail_engine/chat.py",
                "sidecar/app/mail_engine/outbound.py"):
        src = (ROOT / rel).read_text(encoding="utf-8")
        assert "egress_gate" not in src and "MGMT_EGRESS_STATE" not in src and "/run/amastan" not in src, rel
