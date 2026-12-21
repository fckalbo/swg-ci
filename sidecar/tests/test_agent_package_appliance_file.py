"""W6F-INSTALL-R4 (P2 INSTALL-LAB-GATEWAY-DEFAULT): the Windows download names the data gateway.

The installer set the Windows proxy to a built-in lab address (SWG-Agent-Common.ps1) before
enrolment, so a customer PC pointed at a lab address until it enrolled. Now the installer sets a
proxy only when the package names the appliance's data gateway: ``appliance.json`` next to
``ca.crt``, written by the appliance from ``SWG_DATA_IP`` (the source of ``enroll_server_url``),
host plus port 80. Without a usable data address the download ships no such file, and the agent
sets ``proxy_mode=direct`` from desired state after enrolment. Addresses here are documentation
and private test ranges, never the lab's.
"""

from __future__ import annotations

import ipaddress
import json
import re
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from sidecar.app import config as config_mod
from sidecar.app.pilot import agent_package
from sidecar.tests.test_agent_package_appliance_ca import _ca_pem, _package

DATA_IP = "10.213.3.15"
MGMT_IP = "10.213.3.14"
APPLIANCE_FILE = "appliance.json"  # read by SWG-Agent-Common.ps1 Get-SWGApplianceInfo


@pytest.fixture
def bundle(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    monkeypatch.setattr(config_mod, "SWG_MGMT_IP", MGMT_IP, raising=False)
    pkg = _package(tmp_path)
    monkeypatch.setenv("SWG_AGENT_WINDOWS_DIR", str(pkg))
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "ca.crt").write_bytes(_ca_pem())
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    return pkg


def _zip_files(payload: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(BytesIO(payload)) as zf:
        names = zf.namelist()
        assert len(names) == len(set(names))
        return {name: zf.read(name) for name in names}


def _appliance(payload: bytes) -> dict:
    raw = _zip_files(payload)[APPLIANCE_FILE]
    raw.decode("ascii")  # Windows PowerShell 5.1 reads it without a BOM
    return json.loads(raw)


def test_download_names_the_data_gateway_and_enrolment_url(bundle: Path) -> None:
    payload, _ = agent_package.build_agent_zip_bytes()
    assert _appliance(payload) == {
        "data_address": DATA_IP,
        "data_gateway_port": 80,
        "enroll_server_url": f"http://{DATA_IP}:8010",
    }
    files = _zip_files(payload)
    assert "ca.crt" in files  # next to the CA, at the top of the bundle


def test_appliance_file_follows_the_enrolment_address(bundle: Path) -> None:
    payload, _ = agent_package.build_agent_zip_bytes()
    assert _appliance(payload)["enroll_server_url"] == agent_package.enroll_server_url()


def test_appliance_file_is_never_the_management_address(bundle: Path) -> None:
    payload, _ = agent_package.build_agent_zip_bytes()
    assert MGMT_IP.encode() not in _zip_files(payload)[APPLIANCE_FILE]


def test_appliance_file_is_never_the_packaged_one(bundle: Path) -> None:
    planted = {"data_address": "192.0.2.1", "data_gateway_port": 3128, "enroll_server_url": "http://192.0.2.1:8010"}
    (bundle / APPLIANCE_FILE).write_text(json.dumps(planted))  # left by a packager, or planted
    payload, _ = agent_package.build_agent_zip_bytes()
    assert _appliance(payload)["data_address"] == DATA_IP


# Loopback, unspecified, link-local and multicast, IPv4 and IPv6 (W6F-INSTALL-R5 adds the last two
# families and IPv6 unspecified): the PC's own check must refuse the same (test below).
BAD_ADDRESSES = [
    "127.0.0.1", "127.8.9.10", "::1",  # loopback
    "0.0.0.0", "::",  # unspecified
    "169.254.1.1", "169.254.255.254", "fe80::1", "febf::1",  # link-local
    "224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1",  # multicast
]
GOOD_ADDRESSES = [DATA_IP, "192.0.2.10", "198.51.100.7", "223.255.255.1", "240.0.0.1", "169.253.0.1", "fd00:213::79", "2001:db8::1", "fec0::1"]


@pytest.mark.parametrize("bad", ["", "localhost", "data.example", *BAD_ADDRESSES])
def test_no_usable_data_address_ships_no_appliance_file(
    bundle: Path, monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", bad)
    (bundle / APPLIANCE_FILE).write_text(json.dumps({"data_address": "192.0.2.1"}))  # never shipped
    payload, _ = agent_package.build_agent_zip_bytes()
    assert APPLIANCE_FILE not in _zip_files(payload)


def test_outside_appliance_mode_ships_no_appliance_file(bundle: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", False)
    payload, _ = agent_package.build_agent_zip_bytes()
    assert APPLIANCE_FILE not in _zip_files(payload)


def test_ipv6_data_address(bundle: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", "fd00:213::79")
    payload, _ = agent_package.build_agent_zip_bytes()
    assert _appliance(payload) == {
        "data_address": "fd00:213::79",
        "data_gateway_port": 80,
        "enroll_server_url": "http://[fd00:213::79]:8010",
    }


def test_linux_bundle_is_unchanged(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # The release line builds a Linux bundle only when released, with this appliance's CA, its box
    # key and a generic amastan-agent .deb (W7-LINUX L7); the Windows appliance file is never in it.
    from sidecar.tests.test_w7_linux_pack import _box_pem, make_deb

    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", DATA_IP)
    monkeypatch.setenv("SWG_AGENT_LINUX_RELEASED", "1")
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "ca.crt").write_bytes(_ca_pem())
    monkeypatch.setenv("SWG_CERTS_DIR", str(certs))
    linux = tmp_path / "linux"
    linux.mkdir()
    (linux / "amastan-agent_1.2.0_amd64.deb").write_bytes(make_deb("1.2.0", "amd64"))
    monkeypatch.setenv("SWG_AGENT_LINUX_DIR", str(linux))
    payload, _ = agent_package.build_linux_agent_zip_bytes(box_public_pem=_box_pem())
    assert APPLIANCE_FILE not in _zip_files(payload)


# W6F-INSTALL-R5 (P3): the PC's own check (SWG-Agent-Common.ps1 Get-SWGApplianceInfo, through
# Test-SWGUsableDataAddress) refused only loopback, so a hand-edited appliance.json naming 0.0.0.0,
# 169.254.x.x or 224.x.x.x became the Windows proxy. It must refuse what the appliance refuses
# (_data_address). No PowerShell here: each check line of Test-SWGUsableDataAddress is read as the
# address test it is; a line this table does not know fails the test (it cannot be checked).
COMMON_PS = Path(__file__).resolve().parents[2] / "scripts" / "pilot" / "SWG-Agent-Common.ps1"


def _v4(ip: ipaddress._BaseAddress) -> bool:
    return ip.version == 4


PS_REFUSALS = {
    "if ([System.Net.IPAddress]::IsLoopback($Address)) { return $false }": lambda ip: ip.is_loopback,
    "if ($Address.Equals([System.Net.IPAddress]::Any) -or $Address.Equals([System.Net.IPAddress]::IPv6Any)) { return $false }":
        lambda ip: ip in (ipaddress.ip_address("0.0.0.0"), ipaddress.ip_address("::")),
    "if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }":
        lambda ip: _v4(ip) and ip.packed[0] == 169 and ip.packed[1] == 254,
    "if ($b[0] -ge 224 -and $b[0] -le 239) { return $false }":
        lambda ip: _v4(ip) and 224 <= ip.packed[0] <= 239,
    "if ($Address.IsIPv6LinkLocal -or $Address.IsIPv6Multicast) { return $false }":
        lambda ip: not _v4(ip) and (ip in ipaddress.ip_network("fe80::/10") or ip in ipaddress.ip_network("ff00::/8")),
}


def _ps_function(name: str) -> list[str]:
    text = COMMON_PS.read_text(encoding="ascii")
    m = re.search(r"^function " + re.escape(name) + r" \{\n(.*?)^\}", text, re.S | re.M)
    assert m, f"{name} is missing from {COMMON_PS.name}"
    return [ln.split("  #")[0].strip() for ln in m.group(1).splitlines() if ln.strip() and not ln.strip().startswith("#")]


def _ps_refuses(ip: ipaddress._BaseAddress) -> bool:
    refusals = []
    for ln in _ps_function("Test-SWGUsableDataAddress"):
        if "return $false" in ln:
            assert ln in PS_REFUSALS, f"unknown check in Test-SWGUsableDataAddress: {ln}"
            refusals.append(PS_REFUSALS[ln])
    return any(r(ip) for r in refusals)


def test_pc_check_is_used_for_the_data_address() -> None:
    body = "\n".join(_ps_function("Get-SWGApplianceInfo"))
    assert "-not (Test-SWGUsableDataAddress -Address $ip)) {" in body
    assert "throw $bad" in body


@pytest.mark.parametrize("addr", BAD_ADDRESSES + GOOD_ADDRESSES)
def test_pc_refuses_what_the_appliance_refuses(monkeypatch: pytest.MonkeyPatch, addr: str) -> None:
    monkeypatch.setattr(config_mod, "SWG_APPLIANCE_MODE", True)
    monkeypatch.setattr(config_mod, "SWG_DATA_IP", addr)
    appliance_refuses = agent_package._data_address() is None
    assert appliance_refuses == (addr in BAD_ADDRESSES)
    assert _ps_refuses(ipaddress.ip_address(addr)) == appliance_refuses, addr
