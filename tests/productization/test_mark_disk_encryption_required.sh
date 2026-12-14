#!/usr/bin/env bash
set -euo pipefail
[[ ${EUID:-0} -eq 0 ]] || { echo "FAIL: run as root" >&2; exit 1; }
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MARKER=/etc/amastan/disk-encryption-required
rm -f "$MARKER"
export PATH=/usr/local/go123/bin:${PATH:-}
if ! command -v go >/dev/null 2>&1; then
  gopath_bin=
  gopath_bin=$(go env GOPATH 2>/dev/null)
  export PATH="${gopath_bin}/bin:${PATH}"
fi
cd "$REPO_ROOT/appliance-cli"
BIN=$(mktemp)
trap 'rm -f "$BIN" "$MARKER"' EXIT
go build -o "$BIN" ./cmd/amastan-priv/
"$BIN" mark-disk-encryption-required
[[ -f $MARKER ]] || { echo "FAIL: $MARKER not created" >&2; exit 1; }
stat -c '%u %a' "$MARKER" | grep -q '^0 644' || stat -c '%u %a' "$MARKER" | grep -q '^0 600'
echo "OK: mark-disk-encryption-required"