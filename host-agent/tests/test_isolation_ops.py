"""Plane isolation nftables rendering and apply (nft mocked)."""

from __future__ import annotations

import ipaddress

import pytest

from swg_host_agent.isolation_ops import (
    apply_plane_isolation,
    isolated_requires_reason,
    render_isolation_nft,
)
from swg_host_agent.models import (
    DataInterfaceDesiredConfig,
    HostInterfaceIpv4Config,
    InterfaceDesiredConfig,
    NetworkDesiredDocument,
)


def _dual(*, isolation: str = "isolated") -> NetworkDesiredDocument:
    return NetworkDesiredDocument(
        management=InterfaceDesiredConfig(
            interface="enp1s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("10.0.1.50"),
                prefix_length=24,
                gateway=ipaddress.IPv4Address("10.0.1.1"),
            ),
        ),
        data=DataInterfaceDesiredConfig(
            interface="enp2s0",
            ipv4=HostInterfaceIpv4Config(
                address=ipaddress.IPv4Address("10.10.0.2"),
                prefix_length=24,
            ),
        ),
        plane_isolation=isolation,  # type: ignore[arg-type]
    )


def test_isolated_reason_none_when_dual_nic() -> None:
    assert isolated_requires_reason(_dual()) is None


def test_isolated_reason_when_data_missing() -> None:
    doc = NetworkDesiredDocument.model_construct(
        schema_version=2,
        management=InterfaceDesiredConfig(interface="enp1s0", dhcp4=True),
        data=None,
        plane_isolation="isolated",
    )
    assert isolated_requires_reason(doc) == "Isolated requires a distinct data interface"


def test_render_uses_interface_names_not_ips() -> None:
    text = render_isolation_nft(_dual())
    assert 'iifname "enp2s0"' in text
    assert 'oifname "enp1s0"' in text
    assert "10.0.1.50" not in text
    assert "tcp dport { 22, 8080" in text
    assert "tcp dport { 80, 443" in text


def test_apply_linked_only_flushes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(args, check=False, input_text=None):  # noqa: ANN001
        calls.append(list(args))

        class R:
            returncode = 0
            stderr = ""
            stdout = ""

        return R()

    monkeypatch.setattr("swg_host_agent.isolation_ops._run_nft", fake_run)
    apply_plane_isolation(_dual(isolation="linked"))
    assert calls == [["delete", "table", "inet", "ai_swg_plane"]]


def test_apply_isolated_loads_nft_script(monkeypatch: pytest.MonkeyPatch) -> None:
    scripts: list[str] = []

    def fake_run(args, check=False, input_text=None):  # noqa: ANN001
        if input_text:
            scripts.append(input_text)

        class R:
            returncode = 0
            stderr = ""
            stdout = ""

        return R()

    monkeypatch.setattr("swg_host_agent.isolation_ops._run_nft", fake_run)
    apply_plane_isolation(_dual())
    assert scripts
    assert 'iifname "enp2s0" oifname "enp1s0" drop' in scripts[0]


def test_apply_none_flushes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(args, check=False, input_text=None):  # noqa: ANN001
        calls.append(list(args))

        class R:
            returncode = 0
            stderr = ""
            stdout = ""

        return R()

    monkeypatch.setattr("swg_host_agent.isolation_ops._run_nft", fake_run)
    apply_plane_isolation(None)
    assert calls == [["delete", "table", "inet", "ai_swg_plane"]]
