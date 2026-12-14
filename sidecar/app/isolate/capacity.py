"""X1 slice 1: size the isolation pool from the box, not from a fixed SKU cap.

Pure functions + a /proc reader. The pool manager (next slice) uses ``plan_capacity`` to decide
how many sessions to pre-warm and ``queue_eta_seconds`` to show a wait time instead of the busy page.
Per-session costs default to the P8 measurement on the lab appliance (doc 13 §4): an interactive
Firefox session took 0.7–1.1 GB. The safe-view figure is a design target to be measured in slice 2.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass

from .. import config

MIB = 1024 * 1024

# (RAM MiB, CPU cores) per concurrent session.
TIER_COST = {
    "interactive": (1100, 0.5),  # P8 measured upper bound; Goblin hop itself reserves 2 cores / 2.6 GB
    "safe_view": (150, 0.1),  # target, not measured yet
}


@dataclass(frozen=True)
class HostResources:
    mem_available_mib: int
    cpu_count: int
    load1: float = 0.0


def read_host_resources(proc: str = "/proc") -> HostResources:
    mem_kib = 0
    with open(os.path.join(proc, "meminfo"), encoding="ascii") as fh:
        for line in fh:
            if line.startswith("MemAvailable:"):
                mem_kib = int(line.split()[1])
                break
    try:
        with open(os.path.join(proc, "loadavg"), encoding="ascii") as fh:
            load1 = float(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        load1 = 0.0
    return HostResources(mem_available_mib=mem_kib // 1024, cpu_count=os.cpu_count() or 1, load1=load1)


def plan_capacity(
    res: HostResources,
    *,
    tier: str,
    reserve_mib: int | None = None,
    reserve_cpu: float | None = None,
) -> dict[str, int | float | str]:
    """How many sessions of ``tier`` fit, keeping a reserve for the gateway itself.

    The limiting resource is reported so the UI can say *why* (RAM vs CPU), never "unlimited".
    """
    mem_cost, cpu_cost = TIER_COST[tier]
    reserve_mib = int(config.ISOLATE_RESERVE_MIB if reserve_mib is None else reserve_mib)
    reserve_cpu = float(config.ISOLATE_RESERVE_CPU if reserve_cpu is None else reserve_cpu)
    free_mib = max(0, res.mem_available_mib - reserve_mib)
    free_cpu = max(0.0, res.cpu_count - reserve_cpu - max(0.0, res.load1 - reserve_cpu))
    by_ram = free_mib // mem_cost
    by_cpu = math.floor(free_cpu / cpu_cost) if cpu_cost else by_ram
    sessions = int(max(0, min(by_ram, by_cpu)))
    return {
        "tier": tier,
        "sessions": sessions,
        "limited_by": "ram" if by_ram <= by_cpu else "cpu",
        "by_ram": int(by_ram),
        "by_cpu": int(by_cpu),
        "per_session_mib": mem_cost,
        "per_session_cpu": cpu_cost,
        "reserve_mib": reserve_mib,
        "reserve_cpu": reserve_cpu,
    }


def queue_eta_seconds(*, position: int, capacity: int, avg_session_seconds: float) -> int | None:
    """Rough wait for the ``position``-th person in line (1 = next), assuming sessions end evenly.

    None when capacity is 0: there is no honest ETA, the UI must say "no isolation capacity".
    """
    if position <= 0:
        return 0
    if capacity <= 0 or avg_session_seconds <= 0:
        return None
    # The k-th round of seats frees up after (k - 0.5) average sessions on average.
    rounds = math.ceil(position / capacity)
    return int((rounds - 0.5) * avg_session_seconds)
