#!/usr/bin/env bash
# Remove stale Compose project "swg" (from old `name: swg` before it was swg-project).
# Safe: only stops the legacy project; active stack uses -p swg-project (now also the compose `name:`).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

if docker ps -a --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null | grep -qx swg; then
  echo "==> docker compose -p swg down --remove-orphans"
  docker compose -p swg down --remove-orphans 2>/dev/null || true
  echo "Removed legacy project 'swg'."
else
  echo "No legacy 'swg' compose project containers found."
fi

echo "Active stack: docker compose -p swg-project ps"
