#!/usr/bin/env bash
# Packer provisioner — install gVisor runsc by SHA256-pinned tarball and register
# it as a Docker runtime. Download the pinned artifact and verify SHA256; never
# pipe a remote script into a shell. Default Goblin sessions stay on runc until
# GOBLIN_SESSION_RUNTIME=runsc is set after CTO proof.
set -euo pipefail

# shellcheck disable=SC2034  # read by lib-provision.sh after source
AMASTAN_PROVISION_SCRIPT=00b-install-runsc.sh
# shellcheck source=/var/lib/amastan-build/lib-provision.sh
source /var/lib/amastan-build/lib-provision.sh
trap amastan_provision_end EXIT
amastan_provision_begin

export DEBIAN_FRONTEND=noninteractive

if ! command -v docker >/dev/null 2>&1; then
  echo "00b-install-runsc: docker missing; run 00-install-docker.sh first" >&2
  exit 1
fi

# The pin ships in the source tree, staged to /opt/amastan by 02-stage-appliance-tag.sh (Packer runs this
# script after it). Packer uploads this script alone, so there is no repo next to it to fall back on.
VERSIONS_FILE="/opt/amastan/packaging/image/runsc-versions.env"
[[ -f $VERSIONS_FILE ]] || {
  echo "00b-install-runsc: missing $VERSIONS_FILE (02-stage-appliance-tag.sh must run first)" >&2
  exit 1
}
# shellcheck disable=SC1090
source "$VERSIONS_FILE"

: "${AMASTAN_RUNSC_URL:?set in runsc-versions.env}"
: "${AMASTAN_RUNSC_SHA256:?set in runsc-versions.env}"
: "${AMASTAN_RUNSC_TARBALL:?set in runsc-versions.env}"
INSTALL_PATH="${AMASTAN_RUNSC_INSTALL_PATH:-/usr/local/bin/runsc}"

WORKDIR="$(mktemp -d /tmp/amastan-runsc.XXXXXX)"
cleanup() { rm -rf "$WORKDIR"; }
trap 'cleanup; amastan_provision_end' EXIT

STAGE=""
for candidate in \
  "/var/lib/amastan-build/amastan-payload/${AMASTAN_RUNSC_TARBALL}" \
  "/opt/amastan/packaging/image/files/${AMASTAN_RUNSC_TARBALL}" \
  "${WORKDIR}/${AMASTAN_RUNSC_TARBALL}"; do
  if [[ -f $candidate ]]; then
    STAGE=$candidate
    break
  fi
done

if [[ -z $STAGE ]]; then
  amastan_apt_get install -y -qq ca-certificates curl zstd
  STAGE="${WORKDIR}/${AMASTAN_RUNSC_TARBALL}"
  echo "00b-install-runsc: fetching pinned tarball"
  curl -fsSL --retry 3 --retry-delay 2 -o "$STAGE" "$AMASTAN_RUNSC_URL"
fi

got="$(sha256sum "$STAGE" | awk '{print $1}')"
if [[ $got != "$AMASTAN_RUNSC_SHA256" ]]; then
  echo "00b-install-runsc: SHA256 mismatch for $STAGE" >&2
  echo "  expected $AMASTAN_RUNSC_SHA256" >&2
  echo "  got      $got" >&2
  exit 1
fi

EXTRACT="${WORKDIR}/extract"
mkdir -p "$EXTRACT"
# Release asset is a zstd tarball of bin/runsc (and related tools).
if command -v zstd >/dev/null 2>&1; then
  zstd -d -c "$STAGE" | tar -x -C "$EXTRACT"
else
  tar --use-compress-program=zstd -xf "$STAGE" -C "$EXTRACT"
fi

RUNSC_SRC="$(find "$EXTRACT" -type f -name runsc | head -n 1 || true)"
[[ -n $RUNSC_SRC && -f $RUNSC_SRC ]] || {
  echo "00b-install-runsc: runsc binary not found inside tarball" >&2
  find "$EXTRACT" -type f | head >&2 || true
  exit 1
}

install -d -m 0755 "$(dirname "$INSTALL_PATH")"
install -m 0755 "$RUNSC_SRC" "$INSTALL_PATH"
# containerd shim helper when present in the same release archive
SHIM_SRC="$(find "$EXTRACT" -type f -name 'containerd-shim-runsc-v1' | head -n 1 || true)"
if [[ -n $SHIM_SRC ]]; then
  install -m 0755 "$SHIM_SRC" "$(dirname "$INSTALL_PATH")/containerd-shim-runsc-v1"
fi

"$INSTALL_PATH" --version >/dev/null

DAEMON_JSON=/etc/docker/daemon.json
install -d -m 0755 /etc/docker
python3 - "$DAEMON_JSON" "$INSTALL_PATH" <<'PY'
import json, sys
from pathlib import Path

path = Path(sys.argv[1])
runsc = sys.argv[2]
data = {}
if path.is_file():
    data = json.loads(path.read_text(encoding="utf-8") or "{}")
if not isinstance(data, dict):
    raise SystemExit(f"daemon.json is not an object: {path}")
features = data.setdefault("features", {})
if not isinstance(features, dict):
    raise SystemExit("daemon.json features must be an object")
features.setdefault("containerd-snapshotter", True)
runtimes = data.setdefault("runtimes", {})
if not isinstance(runtimes, dict):
    raise SystemExit("daemon.json runtimes must be an object")
runtimes["runsc"] = {"path": runsc}
path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"00b-install-runsc: registered runtime runsc -> {runsc} in {path}")
PY

systemctl restart docker.service 2>/dev/null || amastan_ensure_docker_running

if ! docker info -f '{{json .Runtimes}}' 2>/dev/null | grep -q '"runsc"'; then
  echo "00b-install-runsc: WARN: docker info does not list runsc yet (will be required before GOBLIN_SESSION_RUNTIME=runsc)" >&2
else
  echo "00b-install-runsc: docker runtime runsc registered"
fi

echo "00b-install-runsc: OK version=${AMASTAN_RUNSC_VERSION:-unknown} path=$INSTALL_PATH"
