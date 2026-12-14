"""M1 PR5 CI honesty gates — compose / defaults / CLI --confirm.

Accumulate across PR1–PR5 (merge 69):
- Community default SCAN_FAIL_MODE must not be block
- clamd :3310 must not publish on 0.0.0.0 / host
- never compose dns: [blocky]
- CLI mutates for dns/intel require --confirm
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "ops" / "swg-admin.py"
_COMPOSE_GLOBS = (
    "docker-compose.yml",
    "docker-compose.lab-appliance.yml",
    "docker-compose.no-gpu.local.yml",
    "docker-compose.stabilization.yml",
    "docker-compose.oss.yml",
    "compose/archive/docker-compose.ha-data.yml",
)


def _compose_texts() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for rel in _COMPOSE_GLOBS:
        path = ROOT / rel
        if path.is_file():
            out.append((rel, path.read_text(encoding="utf-8")))
    return out


def test_config_default_scan_fail_mode_not_block() -> None:
    from sidecar.app import config

    assert (config.SCAN_FAIL_MODE or "").lower() != "block"


def test_compose_scan_fail_mode_never_defaults_block() -> None:
    for name, text in _compose_texts():
        assert "SCAN_FAIL_MODE=block" not in text, f"{name} must not set SCAN_FAIL_MODE=block"


def test_compose_never_dns_blocky() -> None:
    for name, text in _compose_texts():
        # YAML directive only — comments may mention "dns: [blocky]" as a must-not.
        assert not re.search(r"(?m)^\s+dns:\s*\[\s*blocky", text), f"{name} must not set dns: [blocky]"
        assert not re.search(r"(?m)^\s+dns:\s*\n\s+-\s*blocky\b", text), f"{name} must not set dns: - blocky"
        assert not re.search(r"(?m)^\s+dns:\s+blocky\s*$", text), f"{name} must not set dns: blocky"


def test_clamav_never_publishes_3310_on_any_compose() -> None:
    for name, text in _compose_texts():
        if "clamav:" not in text:
            continue
        m = re.search(r"(?ms)^  clamav:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
        if not m:
            continue
        # Drop trailing comments that sit before the next service key.
        block = "\n".join(
            ln for ln in m.group(1).splitlines() if ln.strip() and not ln.lstrip().startswith("#")
        )
        assert "ports:" not in block, f"{name}: clamav must not publish ports"
        assert "3310:" not in block
        assert "0.0.0.0" not in block


def test_blocky_api_not_on_0_0_0_0() -> None:
    lab = ROOT / "docker-compose.lab-appliance.yml"
    text = lab.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^  blocky:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
    assert m, "blocky service missing from lab-appliance"
    block = m.group(1)
    assert "0.0.0.0:4000" not in block
    assert "127.0.0.1:4000:4000" in block


def _load_cli():
    spec = importlib.util.spec_from_file_location("swg_admin_m1_pr5", CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_cli_parser_show_scan_dns_intel() -> None:
    mod = _load_cli()
    parser = mod.build_parser()
    assert parser.parse_args(["show", "scan", "status"]).show_scan_cmd == "status"
    assert parser.parse_args(["show", "dns", "blocks"]).show_dns_cmd == "blocks"
    assert parser.parse_args(["show", "dns", "status"]).show_dns_cmd == "status"
    assert parser.parse_args(["show", "intel", "status"]).show_intel_cmd == "status"


def test_cli_mutate_requires_confirm() -> None:
    mod = _load_cli()
    parser = mod.build_parser()
    block = parser.parse_args(["configure", "dns", "block", "evil.example"])
    assert block.confirm is False
    with pytest.raises(ValueError, match="--confirm"):
        mod.cmd_configure_dns(block)
    ok = parser.parse_args(["configure", "dns", "block", "evil.example", "--confirm"])
    assert ok.confirm is True
    unblock = parser.parse_args(["configure", "dns", "unblock", "evil.example"])
    assert unblock.confirm is False
    with pytest.raises(ValueError, match="--confirm"):
        mod.cmd_configure_dns(unblock)

    refresh = parser.parse_args(["configure", "intel", "refresh"])
    assert refresh.confirm is False
    with pytest.raises(ValueError, match="--confirm"):
        mod.cmd_configure_intel(refresh)
    refresh_ok = parser.parse_args(["configure", "intel", "refresh", "--confirm", "--airgap"])
    assert refresh_ok.confirm is True
    assert refresh_ok.airgap is True


def test_cli_network_dns_resolvers_moved() -> None:
    mod = _load_cli()
    parser = mod.build_parser()
    args = parser.parse_args(["configure", "network", "dns", "1.1.1.1", "8.8.8.8"])
    assert args.configure_cmd == "network"
    assert args.network_cmd == "dns"
    assert args.resolvers == ["1.1.1.1", "8.8.8.8"]
    # Old top-level configure dns <ip> must no longer parse as resolvers
    with pytest.raises(SystemExit):
        parser.parse_args(["configure", "dns", "1.1.1.1"])


def test_cli_help_lists_m1_verbs() -> None:
    show = subprocess.run(
        [sys.executable, str(CLI), "show", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert show.returncode == 0
    for verb in ("scan", "dns", "intel", "dlp"):
        assert verb in show.stdout
    cfg = subprocess.run(
        [sys.executable, str(CLI), "configure", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cfg.returncode == 0
    assert "dns" in cfg.stdout
    assert "intel" in cfg.stdout


def test_pomerium_never_publishes_on_0_0_0_0() -> None:
    lab = ROOT / "docker-compose.lab-appliance.yml"
    text = lab.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^  pomerium:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
    assert m, "pomerium service missing from lab-appliance"
    block = "\n".join(
        ln for ln in m.group(1).splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    )
    assert "0.0.0.0" not in block
    assert "${SWG_DATA_IP" in block and ":8445:443" in block


def test_ztna_demo_app_never_publishes_ports() -> None:
    lab = ROOT / "docker-compose.lab-appliance.yml"
    text = lab.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^  ztna-demo-app:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
    assert m, "ztna-demo-app missing"
    block = "\n".join(
        ln for ln in m.group(1).splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    )
    assert "ports:" not in block


def test_compose_never_enables_headscale_in_m2() -> None:
    for name, text in _compose_texts():
        # Service key only — comments may mention Headscale as later/gated.
        assert not re.search(r"(?m)^  headscale:\s*$", text), f"{name} must not define headscale service"


def test_cli_ztna_mutate_requires_confirm() -> None:
    mod = _load_cli()
    parser = mod.build_parser()
    seed = parser.parse_args(["configure", "ztna", "seed-demo"])
    assert seed.confirm is False
    with pytest.raises(ValueError, match="--confirm"):
        mod.cmd_configure_ztna(seed)


def test_opa_never_publishes_ports_on_compose() -> None:
    lab = ROOT / "docker-compose.lab-appliance.yml"
    text = lab.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^  opa:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)", text)
    assert m, "opa service missing from lab-appliance"
    block = "\n".join(
        ln for ln in m.group(1).splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    )
    assert "ports:" not in block, "opa must not publish :8181 to host/LAN"

