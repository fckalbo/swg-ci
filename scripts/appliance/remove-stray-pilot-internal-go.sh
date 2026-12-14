#!/usr/bin/env bash
# Remove Go files accidentally rsynced into pilot-connector/internal/ (not a package dir).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIR="${ROOT}/pilot-connector/internal"
for f in tray_windows.go platform_windows.go scan.go scan_test.go; do
  if [[ -f "${DIR}/${f}" ]]; then
    rm -f "${DIR}/${f}"
    echo "removed ${DIR}/${f}"
  fi
done
