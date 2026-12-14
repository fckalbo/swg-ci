#!/usr/bin/env bash
# W2: bind Envoy admin on the compose network (0.0.0.0:9901) and restart
# envoy-a/envoy-b only. Does not touch appeal_bypass_host, docker.sock, or
# host LAN publish of 9901. Not a full HA deploy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

ENVOY_A="${ENVOY_A_CONTAINER:-swg-project-envoy-a-1}"
ENVOY_B="${ENVOY_B_CONTAINER:-swg-project-envoy-b-1}"

echo "==> docker ps (before envoy restart)"
docker ps --filter name=swg-project-envoy --filter name=swg-project-haproxy --filter name=swg-project-sidecar-a --format '{{.Names}} {{.Status}}'

python3 - <<'PY'
from pathlib import Path

old = """admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: 9901"""
new = """admin:
  address:
    socket_address:
      address: 0.0.0.0
      port_value: 9901"""
root = Path("/home/swg/swg-project/config")
for name in ("envoy-a.yaml", "envoy-b.yaml", "envoy.yaml"):
    path = root / name
    if not path.exists():
        print(f"skip missing {path}")
        continue
    text = path.read_text()
    if old in text:
        path.write_text(text.replace(old, new, 1))
        print(f"patched {name}: admin 127.0.0.1 -> 0.0.0.0")
    elif "address: 0.0.0.0" in text.split("admin:", 1)[-1][:200]:
        print(f"{name}: admin already 0.0.0.0")
    else:
        raise SystemExit(f"{name}: admin bind block not found; refuse to rewrite file")
PY

echo "==> restart envoy-a and envoy-b only"
docker restart "${ENVOY_A}" "${ENVOY_B}"

echo "==> wait for envoy healthchecks"
deadline=$((SECONDS + 90))
while true; do
  a="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "${ENVOY_A}")"
  b="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "${ENVOY_B}")"
  echo "  envoy-a=${a} envoy-b=${b}"
  if [[ "${a}" == "healthy" && "${b}" == "healthy" ]]; then
    break
  fi
  if (( SECONDS >= deadline )); then
    echo "ERROR: envoy health timeout" >&2
    docker ps --filter name=swg-project-envoy --format '{{.Names}} {{.Status}}'
    exit 1
  fi
  sleep 3
done

echo "==> docker ps (after)"
docker ps --filter name=swg-project-envoy --filter name=swg-project-haproxy --filter name=swg-project-sidecar-a --format '{{.Names}} {{.Status}} {{.Ports}}'

echo "==> host publish must stay loopback"
docker port "${ENVOY_A}"
docker port "${ENVOY_B}"
