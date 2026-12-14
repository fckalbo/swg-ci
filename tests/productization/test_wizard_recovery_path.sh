#!/usr/bin/env bash
# Go wizard path: recovery pending is written once (no double PrepareRecoveryPending).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT/appliance-cli"
go test ./internal/diskencrypt/ -run TestPrepareRecoveryPendingIdempotent -count=1
echo "OK: wizard recovery pending idempotency"