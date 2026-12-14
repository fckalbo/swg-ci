"""Sidecar process roles (founder pack Phase 4 / X4, doc 10 §3).

Same image, selected by ``SWG_SIDECAR_ROLE``:

* ``classify`` — Envoy pool: classify, DLP tap, audit tunnel, edge-policy bundle, appeals; no admin/pilot; no leader jobs
* ``control`` — Admin UI + data ``/pilot/*`` (DataPlaneGuard on :8001 enrol / :8002 TLS) + classify; leader candidate
* ``jobs`` — leader background workers + health/metrics only (optional dedicated replica)

Leader jobs run on every control/jobs replica that wins the Redis leader lock, so losing one
control replica hands the jobs to the other (fallback leader). Classify replicas never compete.
* ``all`` (default when unset) — legacy monolith for Community / offline pytest
"""

from __future__ import annotations

from typing import Iterable

from . import config

ROLE_ALL = "all"
ROLE_CLASSIFY = "classify"
ROLE_CONTROL = "control"
ROLE_JOBS = "jobs"
_VALID = frozenset({ROLE_ALL, ROLE_CLASSIFY, ROLE_CONTROL, ROLE_JOBS})


def normalize_role(raw: str | None = None) -> str:
    value = (raw if raw is not None else getattr(config, "SWG_SIDECAR_ROLE", "") or "").strip().lower()
    if not value:
        return ROLE_ALL
    if value not in _VALID:
        return ROLE_ALL
    return value


def current_role() -> str:
    return normalize_role()


def runs_leader_jobs(role: str | None = None) -> bool:
    r = normalize_role(role)
    return r in (ROLE_ALL, ROLE_CONTROL, ROLE_JOBS)


def mounts_group(group: str, role: str | None = None) -> bool:
    """Whether this process should ``include_router`` for a named group."""
    r = normalize_role(role)
    if r == ROLE_ALL:
        return True
    if r == ROLE_CLASSIFY:
        return group in ("classify", "health")
    if r == ROLE_CONTROL:
        return group != "jobs_only"
    if r == ROLE_JOBS:
        return group in ("health", "jobs_only")
    return True


def include_routers(app, items: Iterable[tuple[str, object]]) -> None:
    """``items`` = (group, router). group is classify | control | health | jobs_only."""
    for group, router in items:
        if mounts_group(group):
            app.include_router(router)
