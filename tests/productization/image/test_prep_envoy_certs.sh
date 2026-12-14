#!/usr/bin/env bash
# prep_envoy_certs fills certs/envoy/ even when Docker left an empty root-owned directory.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
die() { echo "FAIL: $*" >&2; exit 1; }
log() { printf '%s\n' "$*"; }
export ROOT="$REPO_ROOT"
# shellcheck source=scripts/appliance/stack-prepare/lib-stack-prepare.sh
source "$REPO_ROOT/scripts/appliance/stack-prepare/lib-stack-prepare.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export ROOT="$work"

c="$ROOT/certs"
mkdir -p "$c"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$c/ca.key" -out "$c/ca.crt" -days 30 -subj /CN=test-ca 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$c/server.key" -out "$c/server.crt" -days 30 -subj /CN=server 2>/dev/null

# Simulate Docker create_host_path: empty directory owned by root (we use a normal empty dir).
mkdir -p "$c/envoy"
chmod 755 "$c/envoy"

prep_envoy_certs

for f in ca.crt server.crt server.key; do
  [[ -s $c/envoy/$f ]] || { echo "FAIL: certs/envoy/$f not populated"; exit 1; }
done
echo "PASS: prep_envoy_certs repopulates an empty certs/envoy directory"