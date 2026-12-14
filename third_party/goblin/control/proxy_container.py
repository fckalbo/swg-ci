"""Observe goblin-proxy container health (optional recreate via scripts/g0-enable-proxy.sh)."""

from __future__ import annotations

import logging
import shutil
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .proxy import DEFAULT_PROXY_CONTAINER

logger = logging.getLogger(__name__)

PROXY_CONTAINER = DEFAULT_PROXY_CONTAINER


@dataclass
class ProxyContainerStatus:
    ok: bool
    message: str = ""


ProxyContainerCheck = Callable[[Any], ProxyContainerStatus]


def _https_probe(settings: Any) -> bool:
    bind = settings.goblin_bind_ip
    port = int(settings.goblin_https_port)
    url = f"https://{bind}:{port}/" if port != 443 else f"https://{bind}/"
    try:
        proc = subprocess.run(
            ["curl", "-kfsS", "--max-time", "3", url],
            capture_output=True,
            timeout=5,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _docker_cli() -> str | None:
    return shutil.which("docker")


def _docker_start(name: str) -> bool:
    if not _docker_cli():
        return False
    try:
        proc = subprocess.run(
            ["docker", "start", name],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return proc.returncode == 0
    except OSError:
        return False


def _docker_inspect_status(name: str) -> str | None:
    if not _docker_cli():
        return None
    try:
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Status}}", name],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return (proc.stdout or "").strip() or None


def proxy_container_status_from_runner(runner: Any) -> ProxyContainerStatus:
    if not runner.proxy_status():
        return ProxyContainerStatus(ok=False, message="goblin-proxy not running")
    return ProxyContainerStatus(ok=True)


def ensure_proxy_container_via_runner(settings: Any) -> ProxyContainerStatus:
    from .runner_client import RunnerClient

    path = settings.goblin_runner_socket
    client = RunnerClient(path)
    return proxy_container_status_from_runner(client)


def ensure_proxy_container(
    settings: Any,
    *,
    wait_seconds: float = 5.0,
) -> ProxyContainerStatus:
    """Return whether the Caddy front proxy is up; does not auto-create the container."""
    if not settings.goblin_proxy_enabled:
        return ProxyContainerStatus(ok=True)

    if not _docker_cli():
        logger.error("goblin-proxy check failed: docker CLI not found")
        return ProxyContainerStatus(ok=False, message="docker CLI not found")

    status = _docker_inspect_status(PROXY_CONTAINER)

    def _healthy() -> bool:
        return status == "running" and _https_probe(settings)

    if _healthy():
        return ProxyContainerStatus(ok=True)

    if status in {"exited", "paused", "created"}:
        if _docker_start(PROXY_CONTAINER):
            deadline = time.monotonic() + wait_seconds
            while time.monotonic() < deadline:
                status = _docker_inspect_status(PROXY_CONTAINER) or status
                if status == "running" and _https_probe(settings):
                    return ProxyContainerStatus(ok=True)
                time.sleep(0.5)

    status = _docker_inspect_status(PROXY_CONTAINER)
    msg = (
        "front proxy container missing"
        if status is None
        else f"front proxy container not healthy (docker status={status!r})"
    )
    logger.error("goblin-proxy: %s", msg)
    return ProxyContainerStatus(ok=False, message=msg)