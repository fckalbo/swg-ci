"""E2E stub DNS (stdlib): the forward proxy's resolver in the productization e2e harnesses.

Envoy's forward proxy never uses Docker's DNS (F-001), so the fake sites answer their own names:
every name in E2E_DNS_NAMES (comma separated) gets one A record, E2E_DNS_IP. Anything else is
NXDOMAIN. Started as a thread by the fake site (start() is a no-op without E2E_DNS_IP).
"""
import os
import socket
import struct
import threading


def _answer(q: bytes, names: set, ip: str) -> bytes:
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1 : i + 1 + q[i]].decode())
        i += 1 + q[i]
    qtype = struct.unpack("!H", q[i + 1 : i + 3])[0]
    name = ".".join(labels).lower()
    found = name in names
    addrs = [ip] if found and qtype == 1 else []
    out = struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8180 | (0 if found else 3), 1, len(addrs), 0, 0)
    out += q[12 : i + 5]
    for a in addrs:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(a)
    return out


def _serve(names: set, ip: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 53))
    while True:
        q, peer = s.recvfrom(512)
        try:
            s.sendto(_answer(q, names, ip), peer)
        except (IndexError, struct.error, UnicodeDecodeError) as exc:
            print(f"stub dns: bad query from {peer}: {exc}", flush=True)


def start() -> None:
    ip = os.environ.get("E2E_DNS_IP", "")
    if not ip:
        return
    names = {n.strip().lower() for n in os.environ.get("E2E_DNS_NAMES", "").split(",") if n.strip()}
    threading.Thread(target=_serve, args=(names, ip), daemon=True).start()
