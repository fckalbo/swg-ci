#!/usr/bin/env bash
# Build Goblin control/runner from vendored third_party/goblin; pull pinned infra/session digests.
# G2 entry point: call before customer image bake to preload Goblin layers.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FRAG="${ROOT}/third_party/goblin/deploy/appliance/goblin.compose.yml"

if [[ ! -f "${FRAG}" ]]; then
  echo "ERROR: missing ${FRAG}" >&2
  exit 1
fi

# Image names for compose (override via config/goblin/IMAGE or env).
if [[ -f "${ROOT}/scripts/release/lib-goblin-vendor.sh" ]]; then
  # shellcheck source=scripts/release/lib-goblin-vendor.sh
  source "${ROOT}/scripts/release/lib-goblin-vendor.sh"
  amastan_goblin_load_image_env
  export GOBLIN_CONTROL_IMAGE GOBLIN_RUNNER_IMAGE
fi

GOB_FIXTURE="${ROOT}/config/fixtures/compose-locks.env"
GOB_TMP="$(mktemp -d)"
trap 'rm -rf "${GOB_TMP}"' EXIT
if [[ -f "${GOB_FIXTURE}" ]]; then
  # shellcheck disable=SC1090
  set -a
  source "${GOB_FIXTURE}"
  set +a
fi
chmod +x "${ROOT}/scripts/goblin/render-appliance-env.sh"
"${ROOT}/scripts/goblin/render-appliance-env.sh" --fixture --out "${GOB_TMP}"
export GOBLIN_ENV_FILE="${GOB_TMP}/appliance.env"
# shellcheck disable=SC1090
set -a
source "${GOBLIN_ENV_FILE}"
set +a

export SWG_DATA_IP="${SWG_DATA_IP:-203.0.113.50}"
export GOBLIN_INSTANCE_ID="${GOBLIN_INSTANCE_ID:-goblin-build}"
export GOBLIN_DOCKER_GID="${GOBLIN_DOCKER_GID:-1000}"
export GOBLIN_SESSION_IP_RANGE="${GOBLIN_SESSION_IP_RANGE:-172.30.0.128/25}"
export GOBLIN_HOP_CONTROL_IP="${GOBLIN_HOP_CONTROL_IP:-172.31.1.2}"
export GOBLIN_HOP_PROXY_IP="${GOBLIN_HOP_PROXY_IP:-172.31.1.3}"
export GOBLIN_CONTROL_SESSIONS_IP="${GOBLIN_CONTROL_SESSIONS_IP:-172.30.0.3}"
export GOBLIN_PROXY_IP="${GOBLIN_PROXY_IP:-172.30.0.2}"
export GOBLIN_FIREWALL_HOST_DIR_HOST="${GOBLIN_FIREWALL_HOST_DIR_HOST:-${GOB_TMP}/fw}"
export GOBLIN_TLS_CERT_HOST="${GOBLIN_TLS_CERT_HOST:-${GOB_TMP}/tls.crt}"
export GOBLIN_TLS_KEY_HOST="${GOBLIN_TLS_KEY_HOST:-${GOB_TMP}/tls.key}"
export GOBLIN_TURN_SECRET_FILE_HOST="${GOBLIN_TURN_SECRET_FILE_HOST:-${GOB_TMP}/turn.secret}"

mkdir -p "${GOBLIN_FIREWALL_HOST_DIR_HOST}"

COMPOSE=(docker compose -f "${FRAG}")

echo "==> build goblin-control (sequential; avoids containerd snapshotter races)"
( cd "${ROOT}" && "${COMPOSE[@]}" build goblin-control )
echo "==> build goblin-runner"
( cd "${ROOT}" && "${COMPOSE[@]}" build goblin-runner )

local_control="${GOBLIN_CONTROL_IMAGE:-goblin-control:local}"
local_runner="${GOBLIN_RUNNER_IMAGE:-goblin-runner:local}"
if docker image inspect goblin-control:local >/dev/null 2>&1; then
  if [[ "$local_control" != "goblin-control:local" ]]; then
    docker tag goblin-control:local "$local_control"
  fi
fi
if docker image inspect goblin-runner:local >/dev/null 2>&1; then
  if [[ "$local_runner" != "goblin-runner:local" ]]; then
    docker tag goblin-runner:local "$local_runner"
  fi
fi

CADDY_IMAGE="${GOBLIN_CADDY_IMAGE:-docker.io/library/caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d}"
COTURN_IMAGE="${GOBLIN_COTURN_IMAGE:-coturn/coturn:4.6.2@sha256:4873c54f213ec81f6b4c4c4938b69c922f50b2293ded427f5191472b9a127227}"

echo "==> pull pinned Caddy + coturn"
docker pull "${CADDY_IMAGE}"
docker pull "${COTURN_IMAGE}"

python3 - <<'PY' "${ROOT}"
import json
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
data = json.loads((root / "third_party/goblin/catalog/images.json").read_text(encoding="utf-8"))
for img in data.get("images") or []:
    if img.get("id") == "tor-browser":
        continue
    ref = (img.get("digest") or "").strip()
    if ref.startswith("sha256:"):
        repo = (img.get("repo") or "").strip()
        pull = f"{repo}@{ref}" if repo else ref
    else:
        pull = (img.get("ref") or "").strip()
    if not pull:
        continue
    print(f"==> pull session {img.get('id')}: {pull}")
    subprocess.check_call(["docker", "pull", pull])
PY

echo "OK: Goblin images built/pulled (control=${local_control} runner=${local_runner})"