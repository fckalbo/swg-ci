#!/usr/bin/env bash
# Hot-apply W5 cert-bar files: copy sidecar certificates.py into sidecar-a,
# restart cert-rotator (bind-mounted /scripts) and sidecar-a only. No HA recreate.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
ROTATOR="${CERT_ROTATOR_CONTAINER:-swg-project-cert-rotator-1}"

if docker ps --format '{{.Names}}' | grep -qx "${SIDECAR}"; then
  docker cp "${ROOT}/sidecar/app/certificates.py" "${SIDECAR}:/app/app/certificates.py"
  docker restart "${SIDECAR}"
  echo "OK: copied certificates.py and restarted ${SIDECAR}"
else
  echo "WARN: ${SIDECAR} not running — skipped sidecar hot-apply" >&2
fi

if docker ps --format '{{.Names}}' | grep -qx "${ROTATOR}"; then
  docker restart "${ROTATOR}"
  echo "OK: restarted ${ROTATOR} (scripts bind-mount)"
else
  echo "WARN: ${ROTATOR} not running — skipped rotator restart" >&2
fi
