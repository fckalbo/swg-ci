#!/usr/bin/env bash
# test_community_disk_floor.sh on the public twin (RULING (CTO) #375 PUBLIC TWIN). The twin keeps some of docs/
# (docs/archive/, docs/ops/fixtures/) but never the private docs set docs/release-notes/, so the skip keys on that
# directory, like tests/pilot/test_swg_agent_msi_rollback.sh:55-58, never on the guide file:
#  - twin shape (docs/ with fixtures, no docs/release-notes/): the build values are checked, one named SKIP line, rc 0;
#  - twin shape with a Community DISK_SIZE under the floor still fails;
#  - private shape (docs/release-notes/ there, the guide gone) fails and never skips.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
die() { printf 'test_community_disk_floor_twin: %s\n' "$*" >&2; exit 1; }
tmp=$(mktemp -d "${TMPDIR:-/tmp}/disk-twin.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
FILES=(tests/productization/image/test_community_disk_floor.sh scripts/productization/image/build-qcow2.sh
  appliance-cli/internal/setup/pack.go packaging/image/packer.pkr.hcl docs/release/r1/INSTALL-COMMUNITY.md)

tree() { # tree NAME -> a copy of the files the floor test reads
  local d="$tmp/$1" f
  for f in "${FILES[@]}"; do mkdir -p "$d/$(dirname "$f")"; cp "$REPO_ROOT/$f" "$d/$f"; done
  printf '%s\n' "$d"
}
run() { bash "$1/tests/productization/image/test_community_disk_floor.sh" 2>&1; }

twin_shape() { # twin_shape DIR: docs/ keeps only fixtures, like the public copy
  rm -rf "$1/docs"; mkdir -p "$1/docs/ops/fixtures" "$1/docs/archive"
  printf 'fixture\n' >"$1/docs/ops/fixtures/x.txt"; printf 'old\n' >"$1/docs/archive/x.md"
}
SKIP_LINE='SKIP guide figures: docs/release-notes/ is not in this tree (the public copy carries no private docs)'

# Twin: docs/ with fixtures only.
twin=$(tree twin); twin_shape "$twin"
out=$(run "$twin") || die "the twin shape must pass on its build values: $out"
grep -qxF "$SKIP_LINE" <<<"$out" || die "no named SKIP line on the twin shape: $out"
grep -q 'guide figures skipped' <<<"$out" || die "the OK line must say the guide figures were skipped: $out"

# Twin with a Community disk under the floor: the build values still fail it.
low=$(tree low); twin_shape "$low"
sed -i 's/EXPORT_SKU_FILE=community-standard.env DISK_SIZE=150G/EXPORT_SKU_FILE=community-standard.env DISK_SIZE=120G/' \
  "$low/scripts/productization/image/build-qcow2.sh"
grep -q 'DISK_SIZE=120G' "$low/scripts/productization/image/build-qcow2.sh" || die "could not lower the scratch disk"
out=$(run "$low") && die "a Community disk under the floor must fail on the twin shape too: $out"
grep -q 'below Setup' <<<"$out" || die "the failure must name the floor: $out"

# Private shape: docs/release-notes/ there, the guide gone: FAIL, never a skip.
gone=$(tree gone); mkdir -p "$gone/docs/release-notes"; printf 'note\n' >"$gone/docs/release-notes/x.md"
rm -f "$gone/docs/release/r1/INSTALL-COMMUNITY.md"
out=$(run "$gone") && die "docs/release-notes/ present and the guide gone must fail: $out"
grep -q 'INSTALL-COMMUNITY.md' <<<"$out" || die "the failure must name the guide: $out"
grep -q '^SKIP' <<<"$out" && die "docs/release-notes/ present must never skip: $out"

echo "test_community_disk_floor_twin: OK"
