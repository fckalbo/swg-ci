"""Pure checks for F-059 Envoy volume mounts in rendered compose JSON."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class BindMount:
    source: str
    target: str
    read_only: bool


def parse_compose_volume(vol: Any) -> BindMount | None:
    if isinstance(vol, str):
        parts = vol.split(":")
        if len(parts) < 2:
            return None
        target = parts[1]
        read_only = any(p == "ro" for p in parts[2:])
        return BindMount(source=parts[0], target=target, read_only=read_only)
    if isinstance(vol, dict) and vol.get("type") == "bind":
        target = vol.get("target") or (vol.get("bind") or {}).get("target")
        source = vol.get("source") or (vol.get("bind") or {}).get("source")
        if not source or not target:
            return None
        return BindMount(source=str(source), target=str(target), read_only=bool(vol.get("read_only")))
    return None


def validate_envoy_service_volumes(
    volumes: list[Any],
    *,
    service: str = "envoy",
    layout: str = "",
) -> list[str]:
    """Return human-readable violations (empty list means OK)."""
    prefix = f"{layout} {service}".strip()
    binds = [b for v in volumes or [] if (b := parse_compose_volume(v))]
    errors: list[str] = []

    for b in binds:
        if b.target.rstrip("/").endswith("/ca.key") or b.source.rstrip("/").endswith("/ca.key"):
            errors.append(f"{prefix}: mount references ca.key ({b.source!r} -> {b.target!r})")
        src_norm = b.source.rstrip("/")
        tgt_norm = b.target.rstrip("/")
        if tgt_norm == "/etc/envoy/certs" and src_norm.endswith("/certs") and not src_norm.endswith("/certs/envoy"):
            errors.append(f"{prefix}: whole certs directory mounted on Envoy ({b.source!r})")

    envoy_roots = [b for b in binds if b.target.rstrip("/") == "/etc/envoy/certs"]
    if len(envoy_roots) != 1:
        errors.append(f"{prefix}: expected exactly one /etc/envoy/certs mount, got {len(envoy_roots)}")
        return errors

    root = envoy_roots[0]
    if not root.source.rstrip("/").endswith("/certs/envoy"):
        errors.append(
            f"{prefix}: /etc/envoy/certs source must end with /certs/envoy, got {root.source!r}"
        )
    if not root.read_only:
        errors.append(f"{prefix}: /etc/envoy/certs mount must be read-only")

    per_file = [
        b
        for b in binds
        if b.target.rstrip("/") in {"/etc/envoy/certs/server.crt", "/etc/envoy/certs/server.key", "/etc/envoy/certs/ca.crt"}
    ]
    if per_file:
        errors.append(f"{prefix}: must mount certs/envoy directory, not per-file paths ({per_file!r})")

    return errors