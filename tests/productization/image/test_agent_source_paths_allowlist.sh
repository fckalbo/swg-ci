#!/usr/bin/env bash
# W4-S / F-020: amastan-source-paths allowlist contains agent bake paths.
# Full scripts/pilot/ is not allowlisted while lab IPs remain (F-021); packaging
# entrypoints and pilot-connector non-test sources are listed instead.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MANIFEST="$REPO_ROOT/packaging/image/amastan-source-paths.txt"

die() { printf 'test_agent_source_paths_allowlist: %s\n' "$*" >&2; exit 1; }

[[ -f $MANIFEST ]] || die "missing $MANIFEST"

required=(
  pilot-connector/go.mod
  pilot-connector/cmd/swg-agent/main.go
  pilot-connector/cmd/swg-agent-cli/main.go
  scripts/pilot/package-swg-agent-windows.sh
  scripts/pilot/build-swg-agent-msi.sh
  scripts/pilot/Install-SWG-Agent.bat
  packaging/windows/SWG-Agent.wxs
)

for path in "${required[@]}"; do
  grep -qx "$path" "$MANIFEST" || die "$path missing from amastan-source-paths.txt (F-020)"
done

# Must not ship lab-IP pilot scripts via a blanket directory entry.
if grep -qx 'scripts/pilot/' "$MANIFEST"; then
  die "scripts/pilot/ directory allowlist ships lab IPs (F-021); list packaging files instead"
fi

# Test sources with lab fixtures must not be allowlisted by path.
if grep -qx 'pilot-connector/' "$MANIFEST"; then
  die "pilot-connector/ directory allowlist ships *_test.go lab fixtures; list non-test files instead (or add export-ignore)"
fi
grep -E -q '_test\.go$' "$MANIFEST" && die "allowlist must not name pilot-connector *_test.go files"

printf 'test_agent_source_paths_allowlist: OK\n'
