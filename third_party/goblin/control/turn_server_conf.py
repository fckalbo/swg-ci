"""Render coturn turnserver.conf for appliance (shared with control ICE minting env)."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path

from .firewall import subnet_to_turn_peer_range
from .settings import Settings


class TurnConfigError(ValueError):
    pass


@dataclass(frozen=True)
class TurnRenderInput:
    secret: str
    listening_port: int
    listening_ip: str
    external_ip: str
    relay_min: int
    relay_max: int
    session_subnet: str
    hop_subnet: str
    internal_block_subnets: tuple[str, ...]
    appliance_host_ips: tuple[str, ...]


def _split_csv(raw: str) -> tuple[str, ...]:
    return tuple(p.strip() for p in (raw or "").split(",") if p.strip())


def turn_render_input_from_settings(settings: Settings) -> TurnRenderInput:
    secret = read_turn_secret(settings)
    external = (settings.public_bind_ip or "").strip() or (settings.goblin_public_ip or "").strip()
    if not external:
        raise TurnConfigError("SWG_DATA_IP or GOBLIN_PUBLIC_IP required for external-ip")
    listen = (os.environ.get("GOBLIN_TURN_LISTEN_IP") or "0.0.0.0").strip()
    return TurnRenderInput(
        secret=secret,
        listening_port=int(settings.goblin_turn_port),
        listening_ip=listen,
        external_ip=external,
        relay_min=int(settings.goblin_turn_relay_port_min),
        relay_max=int(settings.goblin_turn_relay_port_max),
        session_subnet=(settings.goblin_session_subnet or "").strip(),
        hop_subnet=(settings.goblin_hop_subnet or "").strip(),
        internal_block_subnets=_split_csv(settings.goblin_internal_block_subnets),
        appliance_host_ips=_split_csv(settings.goblin_appliance_host_ips),
    )


def read_turn_secret(settings: Settings) -> str:
    path = Path(os.environ.get("GOBLIN_TURN_SECRET_FILE", "/run/secrets/turn.secret"))
    if path.is_file():
        raw = path.read_text(encoding="utf-8")
        return raw.replace("\r", "").replace("\n", "").strip()
    secret = (settings.goblin_turn_secret or "").strip()
    if len(secret) < 1:
        raise TurnConfigError("missing turn secret (file or GOBLIN_TURN_SECRET)")
    return secret


def _deny_private_defaults() -> list[str]:
    return [
        "0.0.0.0-0.255.255.255",
        "10.0.0.0-10.255.255.255",
        "100.64.0.0-100.127.255.255",
        "127.0.0.0-127.255.255.255",
        "169.254.0.0-169.254.255.255",
        "172.16.0.0-172.31.255.255",
        "192.168.0.0-192.168.255.255",
        "::1",
    ]


def _deny_cidr(cidr: str) -> str:
    return subnet_to_turn_peer_range(cidr)


def render_turnserver_conf(inp: TurnRenderInput) -> str:
    lines: list[str] = [
        f"listening-port={inp.listening_port}",
        f"listening-ip={inp.listening_ip}",
        f"relay-ip={inp.listening_ip}",
        "fingerprint",
        "lt-cred-mech",
        "use-auth-secret",
        f"static-auth-secret={inp.secret}",
        "realm=goblin",
        "server-name=goblin",
        f"external-ip={inp.external_ip}",
        f"min-port={inp.relay_min}",
        f"max-port={inp.relay_max}",
        "no-cli",
        "no-tls",
        "no-dtls",
        "no-multicast-peers",
        "no-loopback-peers",
    ]
    for rng in _deny_private_defaults():
        lines.append(f"denied-peer-ip={rng}")
    if inp.session_subnet:
        # Sessions live on goblin-sessions; relay candidates may reach session container IPs.
        lines.append(f"allowed-peer-ip={_deny_cidr(inp.session_subnet)}")
    for cidr in inp.internal_block_subnets:
        lines.append(f"denied-peer-ip={_deny_cidr(cidr)}")
    for host in inp.appliance_host_ips:
        lines.append(f"denied-peer-ip={host}-{host}")
    if inp.hop_subnet:
        lines.append(f"denied-peer-ip={_deny_cidr(inp.hop_subnet)}")
    return "\n".join(lines) + "\n"


def render_turnserver_conf_from_settings(settings: Settings) -> str:
    return render_turnserver_conf(turn_render_input_from_settings(settings))