#!/usr/bin/env bash
# DefaultPrivBin must match packaging/image/scripts/015-build-amastan-cli.sh install target.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT/appliance-cli"
export PATH="${PATH:-/usr/local/go/bin:$PATH}"
go test ./internal/diskencrypt/... -run TestDefaultPrivBinMatchesImageInstallScript -count=1