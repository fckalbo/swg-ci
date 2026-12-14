"""Static L1 allow for identity SaaS hosts (Triton timeout must not fail-closed)."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

def _seed_path() -> Path | None:
    raw = (os.getenv("IDENTITY_SAAS_ALLOW_PATH") or "").strip()
    here = Path(__file__).resolve()
    candidates: list[Path] = []
    if raw:
        candidates.append(Path(raw))
    # Repo checkout: sidecar/app/this.py → <repo>/config/
    if len(here.parents) >= 3:
        candidates.append(here.parents[2] / "config" / "identity-saas-allow.txt")
    # Docker image COPY (WORKDIR /app, COPY sidecar/app ./app)
    candidates.append(Path("/config/identity-saas-allow.txt"))
    candidates.append(Path("/swg-repo/config/identity-saas-allow.txt"))
    for path in candidates:
        if path.is_file():
            return path
    return None


@lru_cache(maxsize=1)
def identity_saas_hosts() -> frozenset[str]:
    path = _seed_path()
    if path is None:
        return frozenset()
    hosts: set[str] = set()
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            raw = line.split("#", 1)[0].strip().lower().rstrip(".")
            if raw:
                hosts.add(raw)
    except OSError:
        return frozenset()
    return frozenset(hosts)


def host_is_identity_saas(domain: str | None) -> bool:
    host = (domain or "").strip().lower().rstrip(".")
    if not host:
        return False
    seeds = identity_saas_hosts()
    if host in seeds:
        return True
    if any(host.endswith("." + seed) for seed in seeds):
        return True
    from .policy.google_supported_domains import is_google_accounts_host

    return is_google_accounts_host(host)


def clear_identity_saas_cache() -> None:
    identity_saas_hosts.cache_clear()
