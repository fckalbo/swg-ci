#!/usr/bin/env python3
"""Forward a LAN-facing TCP port to localhost with optional source IP allowlist."""
from __future__ import annotations

import argparse
import ipaddress
import socket
import threading
from pathlib import Path


def load_allowlist(path: str | None, ips: list[str]) -> list[ipaddress._BaseNetwork]:
    nets: list[ipaddress._BaseNetwork] = []
    for raw in ips:
        raw = raw.strip()
        if raw:
            nets.append(ipaddress.ip_network(raw if "/" in raw else f"{raw}/32", strict=False))
    if path:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                nets.append(ipaddress.ip_network(line if "/" in line else f"{line}/32", strict=False))
    return nets


def ip_allowed(peer: str, nets: list[ipaddress._BaseNetwork]) -> bool:
    # Fail closed: never expose the forward without an explicit allowlist.
    if not nets:
        return False
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def _relay(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            src.shutdown(socket.SHUT_RD)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _handle(
    client: socket.socket,
    peer_ip: str,
    allow: list[ipaddress._BaseNetwork],
    target_host: str,
    target_port: int,
) -> None:
    if not ip_allowed(peer_ip, allow):
        client.close()
        return
    try:
        upstream = socket.create_connection((target_host, target_port), timeout=10)
    except OSError:
        client.close()
        return
    t1 = threading.Thread(target=_relay, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=_relay, args=(upstream, client), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    client.close()
    upstream.close()


def serve(
    bind_host: str,
    bind_port: int,
    target_host: str,
    target_port: int,
    allow: list[ipaddress._BaseNetwork],
) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_host, bind_port))
    sock.listen(128)
    mode = f"allowlist={len(allow)}" if allow else "allowlist=open"
    print(
        f"forward {bind_host}:{bind_port} -> {target_host}:{target_port} ({mode})",
        flush=True,
    )
    while True:
        client, addr = sock.accept()
        peer_ip = addr[0]
        threading.Thread(
            target=_handle,
            args=(client, peer_ip, allow, target_host, target_port),
            daemon=True,
        ).start()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--target-host", default="127.0.0.1")
    parser.add_argument("--target-port", type=int)
    parser.add_argument("--allow-file", default="")
    parser.add_argument("--allow-ip", action="append", default=[])
    args = parser.parse_args()
    target_port = args.target_port or args.port
    allow = load_allowlist(args.allow_file or None, args.allow_ip)
    if not allow:
        raise SystemExit(
            "refusing to start: empty allowlist (pass --allow-file and/or --allow-ip)"
        )
    serve(args.bind, args.port, args.target_host, target_port, allow)


if __name__ == "__main__":
    main()
