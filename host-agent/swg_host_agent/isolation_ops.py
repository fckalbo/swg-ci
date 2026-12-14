"""nftables plane isolation keyed by interface role (not hardcoded IPs)."""

from __future__ import annotations

import logging
import shutil
import subprocess

from .models import NetworkDesiredDocument

logger = logging.getLogger(__name__)

TABLE = "ai_swg_plane"
# Management-plane services (Admin UI, SSH, IdP, obs).
MGMT_TCP_PORTS = (22, 8080, 3001, 8090, 9090, 9093)
# Data-plane services (proxy, Goblin RBI hop, sidecar /pilot, sidecar TLS).
DATA_TCP_PORTS = (80, 443, 4443, 8010, 8443)


def isolated_requires_reason(doc: NetworkDesiredDocument) -> str | None:
    """Human error if Isolated cannot be applied. None when Linked or valid Isolated."""
    if doc.plane_isolation != "isolated":
        return None
    if not (doc.data and doc.data.enabled):
        return "Isolated requires a distinct data interface"
    if doc.data.interface == doc.management.interface:
        return "Isolated requires distinct management and data interfaces"
    return None


def _nft_bin() -> str | None:
    return shutil.which("nft")


def _run_nft(args: list[str], *, check: bool = False, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    nft = _nft_bin()
    if not nft:
        logger.warning("nft not installed; plane isolation rules skipped")
        return subprocess.CompletedProcess(args=["nft", *args], returncode=0, stdout="", stderr="nft missing")
    return subprocess.run(
        [nft, *args],
        check=check,
        text=True,
        input=input_text,
        capture_output=True,
    )


def flush_plane_isolation() -> None:
    """Remove the isolation table if it exists."""
    _run_nft(["delete", "table", "inet", TABLE], check=False)


def _port_set(ports: tuple[int, ...]) -> str:
    return ", ".join(str(p) for p in ports)


def render_isolation_nft(doc: NetworkDesiredDocument) -> str:
    """Render an inet table that drops inter-plane forward and wrong-NIC service ports."""
    mgmt_if = doc.management.interface
    data_if = doc.data.interface if doc.data else ""
    mgmt_ports = _port_set(MGMT_TCP_PORTS)
    data_ports = _port_set(DATA_TCP_PORTS)
    return (
        f"table inet {TABLE} {{\n"
        f"  chain input {{\n"
        f"    type filter hook input priority 0; policy accept;\n"
        f'    iifname "{data_if}" tcp dport {{ {mgmt_ports} }} drop\n'
        f'    iifname "{mgmt_if}" tcp dport {{ {data_ports} }} drop\n'
        f"  }}\n"
        f"  chain forward {{\n"
        f"    type filter hook forward priority 0; policy accept;\n"
        f'    iifname "{data_if}" oifname "{mgmt_if}" drop\n'
        f'    iifname "{mgmt_if}" oifname "{data_if}" drop\n'
        f"  }}\n"
        f"}}\n"
    )


def apply_plane_isolation(doc: NetworkDesiredDocument | None) -> None:
    """Apply Isolated rules or remove them for Linked / missing desired."""
    flush_plane_isolation()
    if doc is None or doc.plane_isolation != "isolated":
        return
    reason = isolated_requires_reason(doc)
    if reason:
        raise ValueError(reason)
    script = render_isolation_nft(doc)
    result = _run_nft(["-f", "-"], input_text=script)
    if result.returncode != 0:
        err = (result.stderr or result.stdout or "nft failed").strip()
        logger.error("plane isolation nft apply failed: %s", err)
        raise RuntimeError(f"plane isolation nft apply failed: {err}")
    logger.info(
        "plane isolation isolated mgmt=%s data=%s",
        doc.management.interface,
        doc.data.interface if doc.data else "",
    )
