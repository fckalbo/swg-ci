"""Spawn one Neko container per session. Never privileged. Never mount docker.sock into the session."""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Callable
from typing import Any, Protocol

from .appliance import is_appliance_env
from .bind import validate_appliance_public_ip, validate_bind_ip
from .catalog import image_pull_ref
from .neko_policy import member_env, session_login_username

logger = logging.getLogger("goblin.docker")

# Profile lives on the HOST at this path (compose binds it into goblin-runner for is_file()).
# Docker Engine API SecurityOpt expects seccomp=<JSON content>, not a filesystem path —
# docker CLI rewrites paths; the Python SDK does not (path → "invalid character '/'").
DEFAULT_NEKO_SECCOMP_HOST_PATH = Path(
    "/opt/amastan/third_party/goblin/deploy/appliance/seccomp/neko-session.json"
)
# Tests only: inject a temp host path. Never used to disable the appliance check.
_SECCOMP_HOST_PATH_FOR_TEST: Path | None = None


def neko_seccomp_host_path() -> Path:
    """Host path of the Neko session seccomp profile JSON file."""
    if _SECCOMP_HOST_PATH_FOR_TEST is not None:
        return _SECCOMP_HOST_PATH_FOR_TEST
    env = (os.environ.get("GOBLIN_NEKO_SECCOMP_PATH") or "").strip()
    if env:
        return Path(env)
    return DEFAULT_NEKO_SECCOMP_HOST_PATH


def _load_neko_seccomp_profile_json(profile: Path) -> str:
    """Read and validate seccomp profile JSON; raise RuntimeError if missing/invalid."""
    if not profile.is_file():
        raise RuntimeError(
            f"neko seccomp profile missing on host at {profile}; "
            "refuse session start (no silent unconfined / Docker-default fallback)"
        )
    try:
        raw = profile.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(
            f"neko seccomp profile unreadable at {profile}; refuse session start"
        ) from exc
    try:
        json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"neko seccomp profile invalid JSON at {profile}; "
            "refuse session start (never unconfined)"
        ) from exc
    return raw


def security_opt_with_neko_seccomp(
    security_opt: list[str],
    *,
    appliance: bool,
) -> list[str]:
    """Attach the Neko session seccomp profile as JSON content for the Docker API.

    Strips any prior ``seccomp=`` (including ``unconfined`` or a path). Appliance mode
    fail-closed if the host file is missing or not valid JSON. Non-appliance keeps the
    prior soft-skip when the file is absent (Docker default profile, not unconfined).
    """
    out = [s for s in security_opt if not str(s).startswith("seccomp=")]
    profile = neko_seccomp_host_path()
    if not profile.is_file():
        if appliance:
            raise RuntimeError(
                f"neko seccomp profile missing on host at {profile}; "
                "refuse session start (no silent Docker-default seccomp)"
            )
        return out
    # Invalid JSON always refuses (never seccomp=unconfined / never pass a path).
    raw = _load_neko_seccomp_profile_json(profile)
    out.append(f"seccomp={raw}")
    return out


_MULTIUSER_ADMIN_KEYS = frozenset(
    {
        "NEKO_MEMBER_MULTIUSER_ADMIN_PASSWORD",
        "NEKO_MEMBER_MULTIUSER_USER_PASSWORD",
        "NEKO_PASSWORD_ADMIN",
        "NEKO_PASSWORD",
        "NEKO_MEMBER_MULTIUSER_ADMIN_PROFILE",
        "NEKO_MEMBER_MULTIUSER_USER_PROFILE",
    }
)

class ImageNotPulledError(RuntimeError):
    def __init__(self, ref: str) -> None:
        super().__init__(f"image not pulled: {ref}")
        self.ref = ref


_DIGEST_IN_REF = re.compile(r"@sha256:[a-f0-9]{64}$")


@dataclass
class ContainerSpec:
    session_id: str
    image_ref: str
    image_id: str
    bind_ip: str
    http_port: int
    udp_port: int
    session_password: str
    shm_size: int
    network: str
    mem_limit_mib: int
    cpus: float
    pids_limit: int
    mem_soft_mib: int | None = None
    target_url: str | None = None
    off_path: bool = False
    environment: dict[str, str] = field(default_factory=dict)
    ports: dict[str, tuple[str, int]] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)
    privileged: bool = False
    cap_drop: list[str] = field(default_factory=lambda: ["ALL"])
    # Supervisord in Neko needs these; SYS_ADMIN / NET_ADMIN stay dropped.
    cap_add: list[str] = field(
        default_factory=lambda: ["CHOWN", "SETUID", "SETGID", "FOWNER", "DAC_OVERRIDE"]
    )
    security_opt: list[str] = field(default_factory=lambda: ["no-new-privileges:true"])
    binds: list[str] = field(default_factory=list)
    read_only: bool = True
    # Diag7 (c): read-only root + exact tmpfs map (mode/uid/gid/size). No entrypoint override.
    tmpfs: dict[str, str] = field(
        default_factory=lambda: {
            "/tmp": "rw,noexec,nosuid,size=128m",
            "/var/tmp": "rw,noexec,nosuid,size=64m",
            "/run": "rw,noexec,nosuid,size=32m",
            "/var/run": "rw,noexec,nosuid,size=32m",
            "/var/log": "rw,noexec,nosuid,size=32m",
            "/var/log/neko": "rw,noexec,nosuid,size=16m",
            "/var/log/supervisor": "rw,noexec,nosuid,size=16m",
            "/run/neko": "rw,noexec,nosuid,size=8m",
            "/var/run/neko": "rw,noexec,nosuid,size=8m",
            "/tmp/runtime-neko": "rw,uid=1000,gid=1000,size=16m",
            "/tmp/.X11-unix": "rw,noexec,nosuid,mode=1777,size=8m",
            "/home/neko": "rw,uid=1000,gid=1000,mode=700,size=512m",
            "/home/neko/.config": "rw,uid=1000,gid=1000,size=64m",
            "/home/neko/.config/openbox": "rw,uid=1000,gid=1000,size=16m",
            "/home/neko/.mozilla": "rw,uid=1000,gid=1000,size=256m",
            "/home/neko/.cache": "rw,uid=1000,gid=1000,size=256m",
            "/home/neko/.local": "rw,uid=1000,gid=1000,size=64m",
            "/dev/shm": "rw,nosuid,nodev,size=256m",
            "/usr/share/neko": "rw,size=32m",
        }
    )
    require_digest: bool = True
    behind_proxy: bool = False
    proxy_required: bool = False
    e2e_publish_http: bool = False


def _parse_published_ports(ports: dict[str, Any] | None) -> tuple[int | None, int | None]:
    http: int | None = None
    udp: int | None = None
    for key, bindings in (ports or {}).items():
        if not bindings:
            continue
        host_port = int((bindings[0] or {}).get("HostPort") or 0)
        if host_port <= 0:
            continue
        if key.startswith("8080/"):
            http = host_port
        elif key.endswith("/udp"):
            udp = host_port
    return http, udp


def _prune_session_networks(client: Any, container: Any, allowed: str) -> None:
    allowed = (allowed or "").strip()
    if not allowed:
        return
    try:
        reload = getattr(container, "reload", None)
        if callable(reload):
            reload()
        attrs = getattr(container, "attrs", None) or {}
        nets = (attrs.get("NetworkSettings", {}).get("Networks") or {}).keys()
        for name in list(nets):
            if name == allowed:
                continue
            try:
                client.networks.get(name).disconnect(container, force=True)
                logger.warning(
                    "disconnected session container %s from foreign network %s",
                    getattr(container, "name", container.id),
                    name,
                )
            except Exception:
                logger.warning(
                    "failed disconnecting %s from %s",
                    getattr(container, "name", container.id),
                    name,
                    exc_info=True,
                )
    except Exception:
        logger.warning("prune session networks failed", exc_info=True)


def parse_shm_bytes(shm: str | None) -> int:
    raw = (shm or "2gb").strip().lower()
    if raw.endswith("gb"):
        return int(float(raw[:-2]) * 1024 * 1024 * 1024)
    if raw.endswith("g"):
        return int(float(raw[:-1]) * 1024 * 1024 * 1024)
    if raw.endswith("mb"):
        return int(float(raw[:-2]) * 1024 * 1024)
    return int(raw)


def build_spec(
    *,
    session_id: str,
    image: dict[str, Any],
    bind_ip: str,
    http_port: int,
    udp_port: int,
    session_password: str,
    network: str,
    mem_limit_mib: int,
    cpus: float,
    pids_limit: int,
    target_url: str | None = None,
    tls_cert: Path | str | None = None,
    tls_key: Path | str | None = None,
    ice_servers_json: str | None = None,
    policy: dict[str, Any] | None = None,
    policy_binds: list[str] | None = None,
    require_digest: bool = True,
    behind_proxy: bool = False,
    proxy_required: bool = False,
    appliance: bool = False,
    mgmt_ip: str | None = None,
    instance_id: str | None = None,
) -> ContainerSpec:
    host = (
        validate_appliance_public_ip(bind_ip, mgmt_ip=mgmt_ip)
        if appliance
        else validate_bind_ip(bind_ip)
    )
    ref = image_pull_ref(image)
    if not ref:
        raise ValueError("catalog image missing repo/digest")
    image_id = str(image.get("id") or "firefox")
    catalog_shm = parse_shm_bytes(str(image.get("shm_size") or "2gb"))
    limit_mib = int(mem_limit_mib)
    mem_bytes = limit_mib * 1024 * 1024
    half_cap = mem_bytes // 2
    shm = min(catalog_shm, half_cap) if half_cap > 0 else catalog_shm
    soft_mib = max(1, (limit_mib * 9) // 10)
    username = session_login_username()
    env = {
        # desktop.screen — https://neko.m1k1o.net/docs/v3/configuration/desktop
        "NEKO_DESKTOP_SCREEN": "1280x720@30",
        **member_env(username, session_password, policy),
        "NEKO_WEBRTC_ICELITE": "true",
        "NEKO_WEBRTC_NAT1TO1": host,
        "NEKO_WEBRTC_UDPMUX": str(udp_port),
    }
    binds: list[str] = list(policy_binds or [])
    path_prefix = f"/s/{session_id}/"
    if behind_proxy:
        env["NEKO_SERVER_PROXY"] = "true"
        env["NEKO_SERVER_PATH_PREFIX"] = path_prefix
        env["NEKO_SESSION_COOKIE_ENABLED"] = "true"
        env["NEKO_LEGACY"] = "false"
    else:
        cert = Path(tls_cert) if tls_cert else None
        key = Path(tls_key) if tls_key else None
        if cert and key:
            env["NEKO_SERVER_CERT"] = "/etc/neko/tls.crt"
            env["NEKO_SERVER_KEY"] = "/etc/neko/tls.key"
            binds.append(f"{cert}:/etc/neko/tls.crt:ro")
            binds.append(f"{key}:/etc/neko/tls.key:ro")
    ice = (ice_servers_json or "").strip()
    if ice:
        env["NEKO_WEBRTC_ICESERVERS"] = ice
        env["NEKO_WEBRTC_ICESERVERSFRONTEND"] = ice
    if behind_proxy:
        ports = {f"{int(udp_port)}/udp": (host, int(udp_port))}
    else:
        ports = {
            "8080/tcp": (host, int(http_port)),
            f"{int(udp_port)}/udp": (host, int(udp_port)),
        }
    labels = {
        "goblin.session": session_id,
        "goblin.image_id": image_id,
        "goblin.off_path": "true" if image.get("off_path") else "false",
    }
    if instance_id:
        labels["goblin.instance"] = str(instance_id)
    return ContainerSpec(
        session_id=session_id,
        image_ref=ref,
        image_id=image_id,
        bind_ip=host,
        http_port=int(http_port),
        udp_port=int(udp_port),
        session_password=session_password,
        shm_size=shm,
        network=str(network).strip(),
        mem_limit_mib=limit_mib,
        mem_soft_mib=soft_mib,
        cpus=float(cpus),
        pids_limit=int(pids_limit),
        target_url=target_url,
        off_path=bool(image.get("off_path")),
        environment=env,
        ports=ports,
        labels=labels,
        privileged=False,
        binds=binds,
        require_digest=require_digest,
        behind_proxy=behind_proxy,
        proxy_required=proxy_required,
    )


def spec_is_safe(
    spec: ContainerSpec,
    *,
    appliance: bool = False,
    mgmt_ip: str | None = None,
) -> list[str]:
    """Return lock violations (empty = ok). Used by tests and before start."""
    bad: list[str] = []
    if spec.privileged:
        bad.append("privileged")
    sockish = ("docker.sock", "/var/run/docker.sock")
    for b in spec.binds:
        if any(s in b for s in sockish):
            bad.append("docker.sock")
        host_part = b.split(":")[0].rstrip("/")
        if host_part.endswith(".key"):
            bad.append("tls_key_mount")
    if "ALL" not in spec.cap_drop:
        bad.append("cap_drop")
    forbidden_add = {"SYS_ADMIN", "NET_ADMIN", "SYS_MODULE", "SYS_PTRACE"}
    if forbidden_add.intersection({c.upper() for c in spec.cap_add}):
        bad.append("cap_add")
    try:
        if appliance:
            validate_appliance_public_ip(spec.bind_ip, mgmt_ip=mgmt_ip)
        else:
            validate_bind_ip(spec.bind_ip)
    except ValueError:
        bad.append("bind_ip")
    for ctr, mapping in spec.ports.items():
        if mapping[0] in {"0.0.0.0", "::"}:
            bad.append("port_wildcard")
        if spec.behind_proxy and str(ctr).endswith("/tcp"):
            if spec.e2e_publish_http and mapping[0] == "127.0.0.1":
                continue
            bad.append("published_tcp")
    net = (spec.network or "").strip().lower()
    if not net or net in {"bridge", "host"}:
        bad.append("network")
    if int(spec.mem_limit_mib) <= 0:
        bad.append("mem_limit")
    if float(spec.cpus) <= 0:
        bad.append("cpus")
    if int(spec.pids_limit) <= 0:
        bad.append("pids_limit")
    env = spec.environment
    provider = (env.get("NEKO_MEMBER_PROVIDER") or "").strip().lower()
    if provider == "multiuser":
        bad.append("multiuser_provider")
    for key in env:
        if key in _MULTIUSER_ADMIN_KEYS or key.startswith("NEKO_MEMBER_MULTIUSER_"):
            bad.append("multiuser_env")
        if key in {"NEKO_ICELITE", "NEKO_NAT1TO1", "NEKO_UDPMUX"}:
            bad.append("neko_v2_env")
    if spec.require_digest and not _DIGEST_IN_REF.search(spec.image_ref):
        bad.append("unpinned_image")
    if spec.proxy_required and not spec.behind_proxy:
        bad.append("proxy_required")
    return bad


@dataclass(frozen=True)
class OomSnapshot:
    oom_killed: bool
    oom_kill_count: int


class SessionRunner(Protocol):
    def start(self, spec: ContainerSpec) -> str: ...
    def stop(self, container_id: str) -> None: ...
    def alive(self, container_id: str) -> bool: ...
    def image_status(self, ref: str) -> dict[str, Any]: ...
    def pull(self, ref: str) -> dict[str, Any]: ...
    def list_session_containers(self, *, instance_id: str | None = None) -> list[dict[str, str]]: ...
    def read_image_file(self, image_ref: str, path_in_image: str) -> bytes | None: ...
    def oom_snapshot(self, container_id: str) -> OomSnapshot: ...
    def neko_http_base(self, container_id: str, session_id: str, network: str) -> str: ...
    def published_session_ports(self, container_id: str) -> tuple[int | None, int | None]: ...


class FakeRunner:
    """In-process runner for tests. Does not talk to Docker."""

    def __init__(self, *, instance_id: str = "test-instance") -> None:
        self.started: dict[str, ContainerSpec] = {}
        self.foreign: dict[str, ContainerSpec] = {}
        self.stopped: list[str] = []
        self.pulled: list[str] = []
        self.local_images: dict[str, str] = {}
        self._n = 0
        self._instance_id = instance_id

    def start(self, spec: ContainerSpec) -> str:
        violations = spec_is_safe(spec)
        if violations:
            raise RuntimeError(f"unsafe spec: {violations}")
        if not self.image_status(spec.image_ref).get("pulled"):
            raise ImageNotPulledError(spec.image_ref)
        self._n += 1
        cid = f"fake-{spec.session_id}"
        self.started[cid] = spec
        return cid

    def stop(self, container_id: str) -> None:
        self.stopped.append(container_id)
        self.started.pop(container_id, None)

    def alive(self, container_id: str) -> bool:
        return container_id in self.started

    def image_status(self, ref: str) -> dict[str, Any]:
        catalog_digest = ref.split("@", 1)[1] if "@" in ref else None
        stored = self.local_images.get(ref)
        pulled = stored is not None
        return {"digest": catalog_digest, "pulled": pulled and catalog_digest is not None}

    def pull(self, ref: str) -> dict[str, Any]:
        self.pulled.append(ref)
        digest = ref.split("@", 1)[1] if "@" in ref else f"sha256:fake-{len(self.pulled):04d}"
        self.local_images[ref] = digest
        return {"digest": digest, "pulled": True}

    def add_foreign_session(self, spec: ContainerSpec, *, container_id: str | None = None) -> str:
        cid = container_id or f"foreign-{spec.session_id}"
        self.foreign[cid] = spec
        return cid

    def list_session_containers(self, *, instance_id: str | None = None) -> list[dict[str, str | dict[str, str]]]:
        rows: list[dict[str, str | dict[str, str]]] = []
        for cid, spec in {**self.started, **self.foreign}.items():
            rows.append(
                {
                    "id": cid,
                    "session_id": spec.session_id,
                    "labels": dict(spec.labels),
                }
            )
        return rows

    def read_image_file(self, image_ref: str, path_in_image: str) -> bytes | None:
        ref = (image_ref or "").lower()
        if "firefox" in ref or "tor-browser" in ref:
            return b'{"policies": {"DisablePrivateBrowsing": true}}'
        if "brave" in ref:
            return b'{"SyncDisabled": true}'
        if "chrome" in ref or "google-chrome" in ref:
            return b'{"SyncDisabled": true}'
        return b"{}"

    def oom_snapshot(self, container_id: str) -> OomSnapshot:
        return OomSnapshot(oom_killed=False, oom_kill_count=0)

    reachable_base_for: Callable[[str], str] | None = None

    def neko_http_base(self, container_id: str, session_id: str, network: str) -> str:
        if self.reachable_base_for is not None:
            return self.reachable_base_for(session_id)
        return f"http://127.0.0.1:1/s/{session_id}/"

    def published_session_ports(self, container_id: str) -> tuple[int | None, int | None]:
        spec = self.started.get(container_id) or self.foreign.get(container_id)
        if spec is None:
            return None, None
        return int(spec.http_port), int(spec.udp_port)


class DockerRunner:
    def __init__(self, client: Any | None = None) -> None:
        self._client = client

    def _client_obj(self) -> Any:
        if self._client is None:
            import docker

            self._client = docker.from_env()
        return self._client

    def start(self, spec: ContainerSpec) -> str:
        mgmt = (os.environ.get("GOBLIN_MGMT_IP") or os.environ.get("SWG_MGMT_IP") or "").strip()
        violations = spec_is_safe(
            spec,
            appliance=is_appliance_env(),
            mgmt_ip=mgmt or None,
        )
        if violations:
            raise RuntimeError(f"unsafe spec: {violations}")
        client = self._client_obj()
        if not self.image_status(spec.image_ref).get("pulled"):
            raise ImageNotPulledError(spec.image_ref)
        mem_bytes = int(spec.mem_limit_mib) * 1024 * 1024
        soft_bytes = int(spec.mem_soft_mib or (spec.mem_limit_mib * 9) // 10) * 1024 * 1024
        # W4-RB: optional gVisor runsc; refuse if selected but missing (no runc downgrade).
        from .session_runtime import (
            RuntimeUnavailableError,
            docker_run_kwargs_for_runtime,
            resolve_session_runtime,
            security_opt_for_runtime,
        )

        try:
            runtime = resolve_session_runtime(client=client)
        except RuntimeUnavailableError:
            raise
        # W3-R2 F-019: host-path seccomp for dockerd under runc; under runsc gVisor
        # is the syscall boundary (see deploy/appliance/seccomp/RUNSC.md).
        seccomp = security_opt_for_runtime(
            list(spec.security_opt),
            runtime=runtime,
            appliance=is_appliance_env(),
            attach_neko_seccomp=security_opt_with_neko_seccomp,
        )
        run_kw: dict[str, Any] = {
            "name": f"goblin-{spec.session_id}",
            "detach": True,
            "privileged": False,
            "cap_drop": list(spec.cap_drop),
            "cap_add": list(spec.cap_add),
            "security_opt": seccomp,
            "shm_size": spec.shm_size,
            "network": spec.network,
            "mem_limit": mem_bytes,
            "memswap_limit": mem_bytes,
            "mem_reservation": soft_bytes,
            "nano_cpus": int(float(spec.cpus) * 1_000_000_000),
            "pids_limit": int(spec.pids_limit),
            "ports": spec.ports,
            "environment": spec.environment,
            "labels": spec.labels,
            "restart_policy": {"Name": "no"},
            "extra_hosts": {},
            "read_only": bool(spec.read_only),
        }
        run_kw.update(docker_run_kwargs_for_runtime(runtime))
        if spec.tmpfs:
            run_kw["tmpfs"] = dict(spec.tmpfs)
        if spec.binds:
            run_kw["volumes"] = list(spec.binds)
        container = client.containers.run(spec.image_ref, **run_kw)
        _prune_session_networks(client, container, spec.network)
        return str(container.id)

    def published_session_ports(self, container_id: str) -> tuple[int | None, int | None]:
        if not container_id:
            return None, None
        try:
            c = self._client_obj().containers.get(container_id)
        except Exception:
            return None, None
        c.reload()
        ports = (c.attrs.get("NetworkSettings", {}).get("Ports") or {}) or {}
        return _parse_published_ports(ports)

    def neko_http_base(self, container_id: str, session_id: str, network: str) -> str:
        if not container_id:
            raise RuntimeError("missing container id")
        client = self._client_obj()
        container = client.containers.get(container_id)
        container.reload()
        nets = container.attrs.get("NetworkSettings", {}).get("Networks") or {}
        net = nets.get(network)
        if not net:
            raise RuntimeError(f"container not on network {network!r}")
        ip = (net.get("IPAddress") or "").strip()
        if not ip:
            raise RuntimeError(f"no IP for session on network {network!r}")
        prefix = f"/s/{session_id}/"
        return f"http://{ip}:8080{prefix}"

    def stop(self, container_id: str) -> None:
        if not container_id:
            return
        client = self._client_obj()
        try:
            c = client.containers.get(container_id)
        except Exception:
            return
        try:
            c.stop(timeout=10)
        except Exception:
            pass
        try:
            c.remove(force=True)
        except Exception:
            pass

    def alive(self, container_id: str) -> bool:
        if not container_id:
            return False
        try:
            c = self._client_obj().containers.get(container_id)
        except Exception:
            return False
        return str(c.status) == "running"

    def image_status(self, ref: str) -> dict[str, Any]:
        if not ref:
            return {"digest": None, "pulled": False}
        try:
            img = self._client_obj().images.get(ref)
        except Exception:
            return {"digest": None, "pulled": False}
        digests = []
        attrs = getattr(img, "attrs", None) or {}
        digests = list(attrs.get("RepoDigests") or [])
        if digests:
            digest = digests[0].split("@", 1)[-1] if "@" in digests[0] else digests[0]
        else:
            digest = getattr(img, "id", None)
            if digest and str(digest).startswith("sha256:"):
                pass
            elif digest:
                digest = f"sha256:{digest}" if len(str(digest)) == 64 else None
        expected = ref.split("@", 1)[1] if "@" in ref else None
        pulled = expected is None or digest == expected or any(expected in d for d in digests)
        return {"digest": expected or digest, "pulled": pulled}

    def pull(self, ref: str) -> dict[str, Any]:
        logger.info("pulling %s", ref)
        self._client_obj().images.pull(ref)
        return self.image_status(ref)

    def list_session_containers(self, *, instance_id: str | None = None) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        try:
            containers = self._client_obj().containers.list(all=True, filters={"label": "goblin.session"})
        except Exception:
            return out
        for c in containers:
            labels = (getattr(c, "labels", None) or {}) or {}
            sid = str(labels.get("goblin.session") or "")
            item: dict[str, str | dict[str, str]] = {
                "id": str(c.id),
                "session_id": sid,
                "labels": {k: str(v) for k, v in labels.items()},
            }
            out.append(item)
        return out

    def read_image_file(self, image_ref: str, path_in_image: str) -> bytes | None:
        if not image_ref or not path_in_image:
            return None
        client = self._client_obj()
        container = None
        try:
            container = client.containers.create(
                image_ref,
                command=["cat", path_in_image],
                user="0:0",
            )
            container.start()
            out = container.wait(timeout=120)
            if int(out.get("StatusCode", 1)) != 0:
                return None
            data = container.logs(stdout=True, stderr=False)
            return bytes(data) if data else b""
        except Exception:
            logger.debug("read_image_file failed ref=%s path=%s", image_ref, path_in_image, exc_info=True)
            return None
        finally:
            if container is not None:
                try:
                    container.remove(force=True)
                except Exception:
                    pass

    def oom_snapshot(self, container_id: str) -> OomSnapshot:
        if not container_id:
            return OomSnapshot(oom_killed=False, oom_kill_count=0)
        try:
            c = self._client_obj().containers.get(container_id)
        except Exception:
            return OomSnapshot(oom_killed=False, oom_kill_count=0)
        attrs = getattr(c, "attrs", None) or {}
        state = attrs.get("State") or {}
        oom_killed = bool(state.get("OOMKilled"))
        count = 0
        try:
            stats = c.stats(stream=False, decode=False)
            if isinstance(stats, dict):
                mem = stats.get("memory_stats") or {}
                count = int(
                    (mem.get("stats") or {}).get("oom_kill")
                    or mem.get("oom_kill")
                    or 0
                )
        except Exception:
            count = 0
        if count == 0:
            count = int(self._cgroup_oom_kill(c.id) or 0)
        return OomSnapshot(oom_killed=oom_killed, oom_kill_count=count)

    def _cgroup_oom_kill(self, container_id: str) -> int | None:
        base = Path("/sys/fs/cgroup")
        if not base.is_dir():
            return None
        prefix = (container_id or "")[:12]
        for ev in base.rglob("memory.events"):
            if prefix and prefix not in str(ev):
                continue
            try:
                for line in ev.read_text(encoding="ascii").splitlines():
                    if line.startswith("oom_kill "):
                        return int(line.split()[1])
            except (OSError, ValueError):
                continue
        return None
