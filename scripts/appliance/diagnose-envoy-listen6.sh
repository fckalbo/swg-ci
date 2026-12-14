#!/usr/bin/env python3
import subprocess

def dump(proc):
    raw = subprocess.check_output(["docker", "exec", "swg-project-envoy-a-1", "cat", proc], text=True)
    print(proc)
    for line in raw.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":
            continue
        ip_hex, port_hex = parts[1].split(":")
        port = int(port_hex, 16)
        print(f"  listen {proc} port={port} hex={ip_hex}")

dump("/proc/net/tcp")
dump("/proc/net/tcp6")

print("\nenvoy log listen/error:")
log = subprocess.check_output(["docker", "logs", "--tail", "80", "swg-project-envoy-a-1"], stderr=subprocess.STDOUT, text=True)
for line in log.splitlines():
    if any(k in line.lower() for k in ("listen", "error", "failed", "address", "lds", "443", " port")):
        print(line)
