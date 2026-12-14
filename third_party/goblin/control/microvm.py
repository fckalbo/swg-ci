"""G4 microVM spike. Default engine stays Docker. See docs/g4-microvm.md."""

from __future__ import annotations

import shutil
from pathlib import Path

from .docker_runner import ContainerSpec, OomSnapshot


def firecracker_present() -> bool:
    return shutil.which("firecracker") is not None or Path("/usr/bin/firecracker").is_file()


def cloud_hypervisor_present() -> bool:
    return shutil.which("cloud-hypervisor") is not None


def kvm_present() -> bool:
    return Path("/dev/kvm").exists()


def probe() -> dict[str, object]:
    fc = firecracker_present()
    ch = cloud_hypervisor_present()
    kvm = kvm_present()
    default_engine = "docker"
    # Lab 8–16 GB guest: microVM is not the default. Docker stays G1–G3.
    return {
        "default_engine": default_engine,
        "kvm": kvm,
        "firecracker": fc,
        "cloud_hypervisor": ch,
        "recommendation": "keep_docker",
        "reason": (
            "MicroVMs are the stronger breakout story (G4+) but not the default: "
            "no Firecracker image catalog yet, Chromium still costs ~2 GB RAM, "
            "and cloning Kasm privileged DinD is forbidden. Keep Docker for G1–G3."
        ),
    }


class MicroVMRunner:
    """Not wired as default. Honest 503 until a measured Firecracker image exists."""

    def start(self, spec: ContainerSpec) -> str:
        raise RuntimeError(
            "GOBLIN_SANDBOX=microvm is a G4 spike, not the live engine. "
            "Use GOBLIN_SANDBOX=docker. See docs/g4-microvm.md."
        )

    def stop(self, container_id: str) -> None:
        return

    def alive(self, container_id: str) -> bool:
        return False

    def image_status(self, ref: str) -> dict[str, object]:
        return {"digest": None, "pulled": False}

    def pull(self, ref: str) -> dict[str, object]:
        raise RuntimeError("microvm runner cannot pull OCI images")

    def list_session_containers(self, *, instance_id: str | None = None) -> list[dict[str, str]]:
        return []

    def read_image_file(self, image_ref: str, path_in_image: str) -> bytes | None:
        return None

    def oom_snapshot(self, container_id: str) -> OomSnapshot:
        return OomSnapshot(oom_killed=False, oom_kill_count=0)

    def neko_http_base(self, container_id: str, session_id: str, network: str) -> str:
        raise RuntimeError("microvm runner cannot resolve session container address")

    def published_session_ports(self, container_id: str) -> tuple[int | None, int | None]:
        _ = container_id
        return None, None
