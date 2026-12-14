"""Allocate HTTP + UDP mux ports on GOBLIN_BIND_IP. One pair per session."""

from __future__ import annotations


class PortError(RuntimeError):
    pass


def allocate_ports(
    used_http: set[int],
    *,
    http_base: int,
    udp_base: int,
    slots: int,
) -> tuple[int, int]:
    slots = max(1, min(100, int(slots)))
    for offset in range(slots):
        http_port = int(http_base) + offset
        if http_port not in used_http:
            return http_port, int(udp_base) + offset
    raise PortError("no free session ports")
