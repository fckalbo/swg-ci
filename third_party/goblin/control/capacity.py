"""Concurrent cap (100), RAM accounting, and CPU budget."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class CapacityDecision:
    ok: bool
    reason: str
    retry_after_seconds: int
    active: int
    max_sessions: int


def mem_available_mib(proc: str = "/proc") -> int | None:
    path = os.path.join(proc, "meminfo")
    try:
        with open(path, encoding="ascii") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def mem_total_mib(proc: str = "/proc") -> int | None:
    path = os.path.join(proc, "meminfo")
    try:
        with open(path, encoding="ascii") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def cpu_count() -> int | None:
    try:
        n = os.cpu_count()
        return int(n) if n and n > 0 else None
    except (TypeError, ValueError):
        return None


def ram_cost_mib(ram_class: str, *, firefox_mib: int, chromium_mib: int) -> int:
    cls = (ram_class or "firefox").strip().lower()
    if cls in {"chromium", "chrome", "brave"}:
        return int(chromium_mib)
    return int(firefox_mib)


def check_capacity(
    *,
    active: int,
    max_sessions: int,
    cost_mib: int,
    cpus: float,
    mem_total: int | None,
    mem_available: int | None,
    reserved_mib: int,
    reserved_cpus: float,
    reserve_mib: int,
    ncpu: int | None,
    cpu_overcommit: float,
    retry_after_seconds: int = 60,
) -> CapacityDecision:
    max_sessions = max(1, min(100, int(max_sessions)))
    active = int(active)
    if active >= max_sessions:
        return CapacityDecision(
            ok=False,
            reason="max_sessions",
            retry_after_seconds=retry_after_seconds,
            active=active,
            max_sessions=max_sessions,
        )

    cost = int(cost_mib)
    res_mib = int(reserved_mib)
    if mem_total is not None:
        budget = int(mem_total) - int(reserve_mib)
        if res_mib + cost > budget:
            return CapacityDecision(
                ok=False,
                reason="ram",
                retry_after_seconds=retry_after_seconds,
                active=active,
                max_sessions=max_sessions,
            )
    if mem_available is not None:
        free = int(mem_available) - int(reserve_mib)
        if free < cost:
            return CapacityDecision(
                ok=False,
                reason="ram",
                retry_after_seconds=retry_after_seconds,
                active=active,
                max_sessions=max_sessions,
            )

    if ncpu is not None:
        cap = float(ncpu) * float(cpu_overcommit)
        if float(reserved_cpus) + float(cpus) > cap:
            return CapacityDecision(
                ok=False,
                reason="cpu",
                retry_after_seconds=retry_after_seconds,
                active=active,
                max_sessions=max_sessions,
            )

    return CapacityDecision(
        ok=True,
        reason="ok",
        retry_after_seconds=0,
        active=active,
        max_sessions=max_sessions,
    )


def seats_left(
    *,
    active: int,
    max_sessions: int,
    mem_total: int | None,
    mem_available: int | None,
    reserved_mib: int,
    reserved_cpus: float,
    reserve_mib: int,
    ncpu: int | None,
    cpu_overcommit: float,
    firefox_mib: int,
    chromium_mib: int,
    session_cpus: float,
) -> dict[str, int]:
    """How many more Firefox-class or Chromium-class sessions fit right now."""
    out = {"firefox": 0, "chromium": 0}
    for label, cost in (("firefox", firefox_mib), ("chromium", chromium_mib)):
        n = 0
        for _ in range(max(0, max_sessions - active)):
            d = check_capacity(
                active=active + n,
                max_sessions=max_sessions,
                cost_mib=cost,
                cpus=session_cpus,
                mem_total=mem_total,
                mem_available=mem_available,
                reserved_mib=reserved_mib + n * cost,
                reserved_cpus=reserved_cpus + n * session_cpus,
                reserve_mib=reserve_mib,
                ncpu=ncpu,
                cpu_overcommit=cpu_overcommit,
            )
            if not d.ok:
                break
            n += 1
        out[label] = n
    return out