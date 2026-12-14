#!/usr/bin/env python3
"""QA stub DNS for audit_regressions: map named hosts to the sink (--host-from-guest).

Reads the name list from tests/productization/vm/qa_stub_dns_names.txt (plus any names
passed with --also). Every listed name gets one A record for --ip (default 10.0.2.2).
Anything else is NXDOMAIN. Stdlib only; no public resolvers.

Example (host side, before a Community regression run)::

    python3 tools/stub_dns.py --bind 127.0.0.1 --port 15353 --ip 10.0.2.2 \\
        --also sink.test
    # then SWG_PROXY_DNS_RESOLVERS=<guest-reachable-address>:15353 and stack restart

The name list is the same one R28/R30 use as allowed-baseline candidates when a
fabricated *.example probe is not allowed by the edition.
"""
from __future__ import annotations

import argparse
import socket
import struct
import sys
import threading
from pathlib import Path

NAMES_FILE = Path(__file__).resolve().parents[1] / "tests/productization/vm/qa_stub_dns_names.txt"


def load_names(*extra: str) -> set[str]:
    names: set[str] = set()
    if NAMES_FILE.is_file():
        for line in NAMES_FILE.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip().lower()
            if line:
                names.add(line)
    for n in extra:
        n = (n or "").strip().lower()
        if n:
            names.add(n)
    return names


def _answer(q: bytes, names: set[str], ip: str) -> bytes:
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


def _serve(bind: str, port: int, names: set[str], ip: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((bind, port))
    print(f"stub dns {bind}:{port} -> {ip} | answers: {len(names)}", flush=True)
    while True:
        q, peer = s.recvfrom(512)
        try:
            s.sendto(_answer(q, names, ip), peer)
        except (IndexError, struct.error, UnicodeDecodeError, OSError) as exc:
            print(f"stub dns: bad query from {peer}: {exc}", flush=True)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=15353)
    p.add_argument("--ip", default="10.0.2.2", help="A record for every listed name (sink / host-from-guest)")
    p.add_argument("--also", action="append", default=[], help="extra name to answer (repeatable)")
    p.add_argument("--list", action="store_true", help="print the name list and exit")
    args = p.parse_args(argv)
    names = load_names(*args.also)
    if args.list:
        for n in sorted(names):
            print(n)
        return 0
    if not names:
        print(f"stub dns: no names (missing {NAMES_FILE}?)", file=sys.stderr)
        return 2
    t = threading.Thread(target=_serve, args=(args.bind, args.port, names, args.ip), daemon=True)
    t.start()
    t.join()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
