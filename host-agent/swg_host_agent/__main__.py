"""Entrypoint: uvicorn over Unix domain socket."""

from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path

import uvicorn

from .app import app

DEFAULT_SOCKET = "/run/ai-swg/host-agent.sock"


def main() -> None:
    parser = argparse.ArgumentParser(description="AI-SWG privileged host network agent")
    parser.add_argument(
        "--socket",
        default=os.getenv("SWG_HOST_AGENT_SOCKET", DEFAULT_SOCKET),
        help="Unix domain socket path",
    )
    parser.add_argument("--log-level", default=os.getenv("SWG_HOST_AGENT_LOG_LEVEL", "info"))
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    sock_path = Path(args.socket)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()

    config = uvicorn.Config(app, uds=str(sock_path), log_level=args.log_level)
    server = uvicorn.Server(config)
    server.run()


if __name__ == "__main__":
    main()
