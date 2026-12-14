"""python -m runner — appliance Docker broker."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from control.appliance import is_appliance_env
from control.appliance_uid import GOBLIN_CONTROL_UID, GOBLIN_RUNNER_SOCKET_GID

from control.writable_probe import assert_writable_directories

from .broker import DockerBroker
from .registry import SessionRegistry
from .server import run_server


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    sock = Path(os.environ.get("GOBLIN_RUNNER_SOCKET", "/run/goblin/runner.sock"))
    catalog = Path(os.environ.get("GOBLIN_CATALOG_PATH", "/app/catalog/images.json"))
    mgmt = (os.environ.get("GOBLIN_MGMT_IP") or os.environ.get("SWG_MGMT_IP") or "").strip()
    sessions_net = (os.environ.get("GOBLIN_SESSION_NETWORK") or "goblin-sessions").strip()
    runner_state_root = Path(os.environ.get("GOBLIN_RUNNER_STATE_DIR", "/var/lib/goblin-runner"))
    state_root = Path(os.environ.get("GOBLIN_STATE_DIR", "/data/var"))
    assert_writable_directories([runner_state_root])
    public_ip = (
        os.environ.get("GOBLIN_PUBLIC_IP")
        or os.environ.get("SWG_DATA_IP")
        or os.environ.get("GOBLIN_BIND_IP")
        or ""
    ).strip()
    control_uid = int(os.environ.get("GOBLIN_CONTROL_UID", str(GOBLIN_CONTROL_UID)))
    socket_gid = int(os.environ.get("GOBLIN_RUNNER_SOCKET_GID", str(GOBLIN_RUNNER_SOCKET_GID)))
    import docker

    client = docker.from_env()
    registry = SessionRegistry()
    broker = DockerBroker(
        client,
        catalog_path=catalog,
        registry=registry,
        sessions_network=sessions_net,
        state_root=state_root,
        public_ip=public_ip,
        appliance=is_appliance_env(),
        mgmt_ip=mgmt,
        runner_state_root=runner_state_root,
    )
    run_server(
        sock,
        broker,
        allowed_control_uid=control_uid,
        socket_gid=socket_gid,
        runner_uid=int(os.environ.get("GOBLIN_RUNNER_UID", "10002")),
    )


if __name__ == "__main__":
    main()