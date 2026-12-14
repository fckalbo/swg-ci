#!/usr/bin/env python3
import subprocess

raw = subprocess.check_output(
    ["docker", "exec", "swg-project-envoy-a-1", "cat", "/proc/net/tcp"],
    text=True,
)
print("LISTEN ports:")
for line in raw.splitlines()[1:]:
    parts = line.split()
    if len(parts) < 4:
        continue
    st = parts[3]
    if st != "0A":
        continue
    ip_hex, port_hex = parts[1].split(":")
    ip_bytes = bytes.fromhex(ip_hex)
    ip = ".".join(str(b) for b in reversed(ip_bytes))
    port = int(port_hex, 16)
    print(f"  {ip}:{port}")

print("\nYAML bind/port hits:")
for path in (
    "/etc/envoy/envoy.yaml",
    "/etc/envoy/dynamic/listeners.yaml",
):
    try:
        text = subprocess.check_output(["docker", "exec", "swg-project-envoy-a-1", "cat", path], text=True)
    except subprocess.CalledProcessError:
        print(path, "missing")
        continue
    for i, line in enumerate(text.splitlines(), 1):
        if any(k in line.lower() for k in ("port_value", "address:", "0.0.0.0", ":80", ":443", "10000")):
            print(f"{path}:{i}:{line}")
