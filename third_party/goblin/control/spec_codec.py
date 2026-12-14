"""Serialize ContainerSpec for the runner RPC."""

from __future__ import annotations

from typing import Any

from .docker_runner import ContainerSpec


def spec_to_dict(spec: ContainerSpec) -> dict[str, Any]:
    return {
        "session_id": spec.session_id,
        "image_ref": spec.image_ref,
        "image_id": spec.image_id,
        "bind_ip": spec.bind_ip,
        "http_port": spec.http_port,
        "udp_port": spec.udp_port,
        "session_password": spec.session_password,
        "shm_size": spec.shm_size,
        "network": spec.network,
        "mem_limit_mib": spec.mem_limit_mib,
        "cpus": spec.cpus,
        "pids_limit": spec.pids_limit,
        "mem_soft_mib": spec.mem_soft_mib,
        "target_url": spec.target_url,
        "off_path": spec.off_path,
        "environment": dict(spec.environment),
        "ports": {k: list(v) for k, v in spec.ports.items()},
        "labels": dict(spec.labels),
        "privileged": spec.privileged,
        "cap_drop": list(spec.cap_drop),
        "cap_add": list(spec.cap_add),
        "security_opt": list(spec.security_opt),
        "binds": list(spec.binds),
        "require_digest": spec.require_digest,
    }


def spec_from_dict(data: dict[str, Any]) -> ContainerSpec:
    ports_raw = data.get("ports") or {}
    ports = {str(k): (str(v[0]), int(v[1])) for k, v in ports_raw.items()}
    return ContainerSpec(
        session_id=str(data["session_id"]),
        image_ref=str(data["image_ref"]),
        image_id=str(data.get("image_id") or "firefox"),
        bind_ip=str(data["bind_ip"]),
        http_port=int(data["http_port"]),
        udp_port=int(data["udp_port"]),
        session_password=str(data["session_password"]),
        shm_size=int(data["shm_size"]),
        network=str(data["network"]),
        mem_limit_mib=int(data["mem_limit_mib"]),
        cpus=float(data["cpus"]),
        pids_limit=int(data["pids_limit"]),
        mem_soft_mib=int(data["mem_soft_mib"]) if data.get("mem_soft_mib") is not None else None,
        target_url=data.get("target_url"),
        off_path=bool(data.get("off_path")),
        environment=dict(data.get("environment") or {}),
        ports=ports,
        labels=dict(data.get("labels") or {}),
        privileged=bool(data.get("privileged")),
        cap_drop=list(data.get("cap_drop") or ["ALL"]),
        cap_add=list(data.get("cap_add") or []),
        security_opt=list(data.get("security_opt") or ["no-new-privileges:true"]),
        binds=list(data.get("binds") or []),
        require_digest=bool(data.get("require_digest", True)),
    )