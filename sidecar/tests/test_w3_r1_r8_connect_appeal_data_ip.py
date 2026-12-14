"""W3-R1 round 8 (P1): CONNECT :8443 exception keys on SWG_DATA_IP only.

APPEAL_BYPASS_HOST may still drive plain :80 appeal_path_bypass, but it must never open
the CONNECT :8443 hole — even when it is a non-loopback IP, and especially when it is
loopback.
"""

from __future__ import annotations

import pytest

from sidecar.app import config, connect_policy as cp
from sidecar.app.edge_policy.wasm_bundle import build_wasm_plugin_config_payload

DATA = "10.0.3.15"
BYPASS_OTHER = "198.51.100.20"
LOOPBACK = "127.0.0.1"


def decide(target, *, appeal_host, **kwargs):
    return cp.decide_connect(
        target,
        inspection=kwargs.pop("inspection", True),
        extra_ports=frozenset(kwargs.pop("extra", ())),
        ip_allowed=lambda ip: ip in set(kwargs.pop("allowed_ips", ())),
        ip_blocked=lambda ip: ip in set(kwargs.pop("blocked_ips", ())),
        operator_suffixes=tuple(kwargs.pop("operator", ())),
        appeal_connect_host=appeal_host,
    )


def test_appeal_tls_connect_ip_uses_swg_data_ip_not_bypass_host(monkeypatch) -> None:
    monkeypatch.setattr(config, "SWG_DATA_IP", DATA)
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", BYPASS_OTHER)
    assert cp.appeal_tls_connect_ip() == DATA
    assert decide(f"{DATA}:8443", appeal_host=cp.appeal_tls_connect_ip()).action == "tunnel"
    refused = decide(f"{BYPASS_OTHER}:8443", appeal_host=cp.appeal_tls_connect_ip())
    assert refused.action == "refuse"
    assert refused.reason == cp.REASON_PORT


def test_appeal_tls_connect_ip_ignores_loopback_bypass_host(monkeypatch) -> None:
    monkeypatch.setattr(config, "SWG_DATA_IP", DATA)
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", LOOPBACK)
    assert cp.appeal_tls_connect_ip() == DATA
    assert decide(f"{DATA}:8443", appeal_host=cp.appeal_tls_connect_ip()).action == "tunnel"
    refused = decide(f"{LOOPBACK}:8443", appeal_host=cp.appeal_tls_connect_ip())
    assert refused.action == "refuse"


@pytest.mark.parametrize("data_ip", ("", LOOPBACK, "0.0.0.0", "swg-data.example.com"))
def test_appeal_tls_connect_ip_empty_when_data_unusable(monkeypatch, data_ip) -> None:
    monkeypatch.setattr(config, "SWG_DATA_IP", data_ip)
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", BYPASS_OTHER)
    assert cp.appeal_tls_connect_ip() == ""
    assert decide(f"{BYPASS_OTHER}:8443", appeal_host=cp.appeal_tls_connect_ip()).action == "refuse"
    assert decide(f"{DATA}:8443", appeal_host=cp.appeal_tls_connect_ip()).action == "refuse"


def test_appeal_tls_connect_ip_normalizes_ipv4_mapped_data(monkeypatch) -> None:
    monkeypatch.setattr(config, "SWG_DATA_IP", f"::ffff:{DATA}")
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", BYPASS_OTHER)
    assert cp.appeal_tls_connect_ip() == DATA


def test_wasm_plugin_config_appeal_tls_connect_ip_from_data_only(monkeypatch) -> None:
    monkeypatch.setattr(config, "SWG_DATA_IP", DATA)
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", BYPASS_OTHER)
    outer = build_wasm_plugin_config_payload(version=1, suffix_bytes=b"x")
    assert outer["appeal_bypass_host"] == BYPASS_OTHER
    assert outer["appeal_tls_connect_ip"] == DATA


def test_wasm_plugin_config_appeal_tls_connect_ip_empty_when_data_loopback(monkeypatch) -> None:
    monkeypatch.setattr(config, "SWG_DATA_IP", LOOPBACK)
    monkeypatch.setattr(config, "APPEAL_BYPASS_HOST", BYPASS_OTHER)
    outer = build_wasm_plugin_config_payload(version=1, suffix_bytes=b"x")
    assert outer["appeal_tls_connect_ip"] == ""
    assert outer["appeal_bypass_host"] == BYPASS_OTHER
