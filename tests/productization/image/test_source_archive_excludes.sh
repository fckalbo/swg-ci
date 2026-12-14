#!/usr/bin/env bash
# Allowlisted git archive must omit lab/dev trees and still include runtime paths.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/productization/image/lib-amastan-source-archive.sh
source "$REPO_ROOT/scripts/productization/image/lib-amastan-source-archive.sh"

die() { printf 'test_source_archive_excludes: %s\n' "$*" >&2; exit 1; }

ref=$(git -C "$REPO_ROOT" rev-parse HEAD)
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

for banned in scripts/appliance/deploy-lab-appliance-ha.sh scripts/host/ .cursor/ tests/productization docker-compose.lab-appliance.yml config/pomerium/ config/lab/ AGENTS.md; do
  hit=$(amastan_git_archive_source "$ref" "$tmpdir/t.tar" && tar -tf "$tmpdir/t.tar" | grep -E "^${banned}" | head -n 1 || true)
  [[ -z $hit ]] || die "archive must not include ${banned} (got $hit)"
done

amastan_git_archive_source "$ref" "$tmpdir/t.tar"
tar -tf "$tmpdir/t.tar" appliance-cli/go.mod >/dev/null 2>&1 || die "archive must still include appliance-cli"
tar -tf "$tmpdir/t.tar" scripts/productization/README.md >/dev/null 2>&1 || die "archive must still include scripts/productization"
tar -xf "$tmpdir/t.tar" -C "$tmpdir" config/pilot-allowlist.txt
grep -q '192\.168\.122' "$tmpdir/config/pilot-allowlist.txt" && die "customer pilot-allowlist must not contain lab IPs"

printf 'test_source_archive_excludes: OK\n'