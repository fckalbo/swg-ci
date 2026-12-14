#!/usr/bin/env bash
# Print live sidecar desired-state proxy_mode and dns.mode (no device token).
set -euo pipefail
docker exec swg-project-sidecar-a-1 python -c '
import asyncio
from app.pilot.desired_state import build_desired_state
body = asyncio.run(build_desired_state("global", "honesty-probe"))
net = body.get("network") or {}
dns = body.get("dns") or {}
print("proxy_mode=" + str(net.get("proxy_mode")))
print("pac_url=" + str(net.get("pac_url")))
print("gateway_host=" + str(net.get("gateway_host")))
print("http_port=" + str(net.get("http_port")))
print("dns_mode=" + str(dns.get("mode")))
print("force_appliance_resolver=" + str(dns.get("force_appliance_resolver")))
if net.get("proxy_mode") != "direct" or dns.get("mode") != "none":
    raise SystemExit("FAIL: expected proxy_mode=direct dns.mode=none")
print("OK")
'
