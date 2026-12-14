"""Runner-side session spec validation (defense in depth)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import unquote

from control.catalog import image_pull_ref, load_catalog
from control.docker_runner import ContainerSpec, spec_is_safe
from control.start_url import APPLIANCE_CA_CONTAINER, APPLIANCE_CA_HOST_SUFFIX

from .protocol import RpcError

_ALLOWED_CAPS = frozenset({"CHOWN", "SETUID", "SETGID", "FOWNER", "DAC_OVERRIDE"})
_FORBIDDEN_BIND_PREFIXES = ("/proc", "/sys", "/etc", "/var/run", "/run/docker.sock", "/dev")
_SESSION_ID_RE = re.compile(r"^gbl_[0-9a-f]{8,32}$")
_RUNNER_STAMP_LABELS = frozenset({"goblin.runner", "goblin.runner_id"})


def _catalog_pull_refs(catalog_path: Path) -> dict[str, str]:
    data = load_catalog(catalog_path)
    out: dict[str, str] = {}
    for img in data.get("by_id", {}).values():
        ref = image_pull_ref(img)
        if ref and "@sha256:" in ref:
            out[ref] = str(img.get("id") or "")
    return out


def _forbidden_spec_keys(data: dict) -> list[str]:
    forbidden = (
        "devices",
        "pid_mode",
        "ipc_mode",
        "uts_mode",
        "userns_mode",
        "sysctls",
        "extra_hosts",
        "dns",
        "volumes_from",
        "network_mode",
        "restart_policy",
        "command",
        "entrypoint",
        "user",
        "working_dir",
        "hostname",
        "domainname",
        "tmpfs",
        "storage_opt",
        "runtime",
        "cgroup_parent",
        "cpu_rt_period",
        "cpu_rt_runtime",
        "device_requests",
        "group_add",
        "oom_score_adj",
        "init",
        "healthcheck",
    )
    return [k for k in forbidden if k in data]


def _validate_bind_allowed(bind: str, *, state_root: Path) -> None:
    """Allow only overlays under state_root/start-url-overlays/.../sessions/.

    Policy binds: container path ends with ``policies.json``.
    Appliance CA binds: host name ends with ``-appliance-ca.crt`` and container
    path is ``APPLIANCE_CA_CONTAINER``. Never accept a host path outside the
    state root (do not widen this for ``/run/secrets`` or ``/etc``).
    """
    parts = (bind or "").split(":")
    if len(parts) != 3 or parts[2] != "ro":
        raise RpcError("unsafe_spec", "bind must be host:container:ro")
    raw_host = unquote(parts[0])
    if ".." in raw_host:
        raise RpcError("unsafe_spec", "bind traversal")
    host = Path(raw_host).resolve()
    root = state_root.resolve()
    try:
        rel = host.relative_to(root)
    except ValueError as exc:
        raise RpcError("unsafe_spec", "bind outside state root") from exc
    segs = rel.parts
    if len(segs) < 4 or segs[0] != "start-url-overlays" or segs[-2] != "sessions":
        raise RpcError("unsafe_spec", "bind not policy overlay")
    container = parts[1]
    host_name = segs[-1]
    if container.endswith("policies.json"):
        return
    if container == APPLIANCE_CA_CONTAINER and host_name.endswith(APPLIANCE_CA_HOST_SUFFIX):
        return
    raise RpcError("unsafe_spec", "bind container path")


def validate_start_spec(
    spec: ContainerSpec,
    spec_raw: dict,
    *,
    catalog_path: Path,
    sessions_network: str,
    public_ip: str,
    appliance: bool,
    mgmt_ip: str | None,
    state_root: Path,
) -> None:
    for key in _forbidden_spec_keys(spec_raw):
        raise RpcError("unsafe_spec", key)

    bad = spec_is_safe(spec, appliance=appliance, mgmt_ip=mgmt_ip)
    if bad:
        raise RpcError("unsafe_spec", ",".join(bad))

    ref = (spec.image_ref or "").strip()
    if "@sha256:" not in ref:
        raise RpcError("unpinned_image", "ref must be repo@sha256:…")
    catalog_refs = _catalog_pull_refs(catalog_path)
    if ref not in catalog_refs:
        raise RpcError("unpinned_image", "ref not in catalog")

    net = (spec.network or "").strip()
    if net != sessions_network:
        raise RpcError("unsafe_spec", "network")
    if net.lower().startswith("container:") or "hop" in net.lower():
        raise RpcError("unsafe_spec", "network")

    if spec.privileged:
        raise RpcError("unsafe_spec", "privileged")
    forbidden = {c.upper() for c in spec.cap_add} - _ALLOWED_CAPS
    if forbidden:
        raise RpcError("unsafe_spec", "cap_add")

    for bind in spec.binds:
        low = bind.lower()
        if "docker.sock" in low:
            raise RpcError("unsafe_spec", "docker.sock")
        if any(low.startswith(p) for p in _FORBIDDEN_BIND_PREFIXES):
            raise RpcError("unsafe_spec", "bind path")
        if ".." in bind.split(":")[0]:
            raise RpcError("unsafe_spec", "bind traversal")
        _validate_bind_allowed(bind, state_root=state_root)

    if not _SESSION_ID_RE.match(spec.session_id):
        raise RpcError("unsafe_spec", "session_id")

    if _RUNNER_STAMP_LABELS.intersection(spec.labels):
        raise RpcError("unsafe_spec", "runner_labels")

    pub = (public_ip or "").strip()
    for _ctr, (host, _port) in spec.ports.items():
        if host in {"0.0.0.0", "::", "*"}:
            raise RpcError("unsafe_spec", "port_wildcard")
        if pub and host != pub:
            raise RpcError("unsafe_spec", "port_bind_ip")

    if spec.security_opt:
        for opt in spec.security_opt:
            if "privileged" in opt.lower():
                raise RpcError("unsafe_spec", "security_opt")