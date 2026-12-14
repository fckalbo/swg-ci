"""W-4 goblin-session-r3: session HostConfig tmpfs + seccomp profile hygiene."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from control.docker_runner import ContainerSpec, DockerRunner

_GOBLIN_ROOT = Path(__file__).resolve().parents[2]
_SECCOMP_DIR = _GOBLIN_ROOT / "deploy" / "appliance" / "seccomp"

# Diag7 (c) tmpfs list with options — must match HostConfig exactly (no entrypoint override).
_EXPECTED_SESSION_TMPFS: dict[str, str] = {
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

# Must never appear in any Goblin seccomp allowlist (prefix match for kexec_*).
_FORBIDDEN_SYSCALLS = (
    "mount",
    "umount2",
    "pivot_root",
    "sethostname",
    "setdomainname",
    "mount_setattr",
    "unshare",
    "setns",
    "bpf",
    "ptrace",
    "init_module",
    "finit_module",
    "delete_module",
    "keyctl",
    "add_key",
    "request_key",
    "open_by_handle_at",
    "perf_event_open",
    "userfaultfd",
    "iopl",
    "ioperm",
    "swapon",
    "swapoff",
    "reboot",
)
_FORBIDDEN_PREFIXES = ("kexec_",)

# Diag8 session-only allowlist additions (NOT splice/adjtimex). fadvise → fadvise64.
_DIAG8_SESSION_SYSCALLS = (
    "rseq",
    "memfd_create",
    "readahead",
    "sendfile",
    "lstat",
    "sched_setaffinity",
    "link",
    "seccomp",
    "mincore",
    "shmat",
    "shmctl",
    "clock_nanosleep",
    "fallocate",
    "personality",
    # DIAG 9 (2026-12-10): automated bisect from moby default; the only extra the session needs.
    # Xorg/supervisord spawn helpers with vfork; without it x-server, neko, openbox and firefox die.
    "vfork",
)
_DIAG8_EXCLUDED = ("splice", "adjtimex")


def _seccomp_profiles() -> list[Path]:
    profiles = sorted(_SECCOMP_DIR.glob("*.json"))
    assert profiles, f"no seccomp profiles under {_SECCOMP_DIR}"
    return profiles


def _profile_syscall_names(path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    names: list[str] = []
    for block in data.get("syscalls") or []:
        for name in block.get("names") or []:
            names.append(str(name))
    return names


def _resolve_syscall_x86_64(name: str) -> int:
    """Resolve syscall name on x86_64 via libseccomp. Missing resolver → fail (never skip)."""
    # python3-seccomp (distro) or pyseccomp
    for mod_name in ("seccomp", "pyseccomp"):
        try:
            mod = __import__(mod_name)
        except ImportError:
            continue
        arch = getattr(getattr(mod, "Arch", None), "X86_64", None)
        if arch is None:
            continue
        resolve = getattr(mod, "resolve_syscall", None)
        if resolve is None:
            continue
        num = int(resolve(arch, name))
        return num

    resolver = shutil.which("scmp_sys_resolver")
    if resolver:
        # Default scmp_sys_resolver uses native arch (x86_64 on this CI/host).
        proc = subprocess.run(
            [resolver, name],
            check=False,
            capture_output=True,
            text=True,
        )
        out = (proc.stdout or "").strip()
        if proc.returncode != 0 or not out:
            return -1
        try:
            return int(out.splitlines()[-1].strip())
        except ValueError:
            return -1

    pytest.fail(
        "missing libseccomp resolver: need python module seccomp/pyseccomp "
        "or scmp_sys_resolver on PATH (never skip)"
    )


def _minimal_spec(**overrides: Any) -> ContainerSpec:
    base = dict(
        session_id="gbl_r3test01",
        image_ref="ghcr.io/example/neko@sha256:" + ("a" * 64),
        image_id="firefox",
        bind_ip="10.0.3.15",
        http_port=8080,
        udp_port=52000,
        session_password="test-password-not-real",
        shm_size=64 * 1024 * 1024,
        network="goblin-sessions",
        mem_limit_mib=1024,
        cpus=1.0,
        pids_limit=256,
    )
    base.update(overrides)
    return ContainerSpec(**base)


class _FakeImages:
    def get(self, ref: str) -> SimpleNamespace:
        return SimpleNamespace(attrs={"RepoDigests": [ref]}, id="sha256:" + ("b" * 64))


class _FakeContainers:
    def __init__(self) -> None:
        self.run_image: str | None = None
        self.run_kwargs: dict[str, Any] | None = None

    def run(self, image: str, **kwargs: Any) -> SimpleNamespace:
        self.run_image = image
        self.run_kwargs = dict(kwargs)

        class _C:
            id = "cid-r3"
            name = "goblin-gbl_r3test01"
            attrs = {"NetworkSettings": {"Networks": {"goblin-sessions": {}}}}

            def reload(self) -> None:
                return None

        return _C()


class _FakeNetworks:
    def get(self, _name: str) -> SimpleNamespace:
        return SimpleNamespace(disconnect=lambda *_a, **_k: None)


class _FakeClient:
    def __init__(self) -> None:
        self.images = _FakeImages()
        self.containers = _FakeContainers()
        self.networks = _FakeNetworks()


def test_session_hostconfig_tmpfs_readonly_no_entrypoint() -> None:
    """HostConfig: diag7 (c) tmpfs+options exactly; read_only; no Entrypoint key."""
    client = _FakeClient()
    runner = DockerRunner(client=client)
    spec = _minimal_spec()
    # Defaults must already be the locked list (build_spec does not override tmpfs).
    assert dict(spec.tmpfs) == _EXPECTED_SESSION_TMPFS
    assert spec.read_only is True

    cid = runner.start(spec)
    assert cid == "cid-r3"
    kw = client.containers.run_kwargs
    assert kw is not None

    assert kw.get("read_only") is True
    assert dict(kw.get("tmpfs") or {}) == _EXPECTED_SESSION_TMPFS
    # No entrypoint override (diag5 mkdir entrypoint is refused for product HostConfig).
    assert "entrypoint" not in kw
    assert "Entrypoint" not in kw
    # Keep existing session lock surface.
    assert kw.get("cap_drop") == ["ALL"]
    assert set(kw.get("cap_add") or []) == {
        "CHOWN",
        "SETUID",
        "SETGID",
        "FOWNER",
        "DAC_OVERRIDE",
    }
    assert "no-new-privileges:true" in (kw.get("security_opt") or [])


def test_seccomp_profile_syscalls_resolve_on_x86_64() -> None:
    """Every syscall name in every Goblin seccomp profile resolves on x86_64."""
    unresolved: list[str] = []
    for profile in _seccomp_profiles():
        for name in _profile_syscall_names(profile):
            num = _resolve_syscall_x86_64(name)
            if num < 0:
                unresolved.append(f"{profile.name}:{name}")
    assert not unresolved, (
        "syscall name(s) do not resolve on x86_64 via libseccomp: "
        + ", ".join(unresolved)
    )


def test_seccomp_profile_forbids_dangerous_syscalls() -> None:
    """Forbidden privileged/escape syscalls must never appear in Goblin profiles."""
    hits: list[str] = []
    for profile in _seccomp_profiles():
        for name in _profile_syscall_names(profile):
            if name in _FORBIDDEN_SYSCALLS or name.startswith(_FORBIDDEN_PREFIXES):
                hits.append(f"{profile.name}:{name}")
    assert not hits, "forbidden syscall(s) present in seccomp profile(s): " + ", ".join(hits)


def test_neko_session_seccomp_has_diag8_names_not_fadvise() -> None:
    """neko-session.json: fadvise64 (not fadvise) + diag8 names; no splice/adjtimex."""
    profile = _SECCOMP_DIR / "neko-session.json"
    assert profile.is_file(), f"missing {profile}"
    names = set(_profile_syscall_names(profile))
    assert "fadvise" not in names, "fadvise must be renamed to fadvise64 on x86_64"
    assert "fadvise64" in names
    missing = [n for n in _DIAG8_SESSION_SYSCALLS if n not in names]
    assert not missing, f"diag8 session syscalls missing from profile: {missing}"
    present_excluded = [n for n in _DIAG8_EXCLUDED if n in names]
    assert not present_excluded, f"diag8 excluded syscalls must not appear: {present_excluded}"
