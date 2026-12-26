#!/usr/bin/env bash
# LAUNCH-DISK-AND-INSTALL-GUIDE: the Community image must meet Setup's disk floor.
# Setup refuses any disk under GlobalMinDiskGiB (appliance-cli/internal/setup/pack.go), and edition images
# still run that check at Review & apply. So the Community image (and the dev build, which renders the
# Community pack), packer's disk_size default and every disk figure in the Community install guide must be
# at least that floor, or a user who follows the guide is refused at the last screen.
# Lite is not checked here (it passes its own size; test_build_qcow2_edition.sh pins it).
# The public twin keeps some of docs/ but never the private docs set docs/release-notes/ (RULING (CTO) #375 PUBLIC
# TWIN): there the build values are still checked and the guide leg prints one named SKIP line. The skip keys on
# docs/release-notes/, like tests/pilot/test_swg_agent_msi_rollback.sh:55-58, never on the guide file: with
# docs/release-notes/ there and the guide gone, this fails. test_community_disk_floor_twin.sh pins all three cases.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$REPO_ROOT/scripts/productization/image/build-qcow2.sh"
PACK="$REPO_ROOT/appliance-cli/internal/setup/pack.go"
PACKER="$REPO_ROOT/packaging/image/packer.pkr.hcl"
GUIDE="$REPO_ROOT/docs/release/r1/INSTALL-COMMUNITY.md"
die() { printf 'test_community_disk_floor: %s\n' "$*" >&2; exit 1; }
for f in "$SRC" "$PACK" "$PACKER"; do [[ -f $f ]] || die "missing $f"; done
have_docs=0
[[ -d "$REPO_ROOT/docs/release-notes" ]] && have_docs=1
[[ $have_docs -eq 0 || -f $GUIDE ]] || die "missing $GUIDE"

floor=$(sed -n 's/^const GlobalMinDiskGiB = \([0-9][0-9]*\)$/\1/p' "$PACK")
[[ $floor =~ ^[0-9]+$ ]] || die "GlobalMinDiskGiB not found in pack.go"

gib() { # gib SIZE -> whole GiB (qemu-img / packer suffixes M, G, T)
  case "$1" in
    *[0-9]T) echo $(( ${1%T} * 1024 )) ;;
    *[0-9]G) echo "${1%G}" ;;
    *[0-9]M) echo $(( ${1%M} / 1024 )) ;;
    *) die "unparsed size: $1" ;;
  esac
}
atleast() { # atleast SIZE WHAT
  local g; g=$(gib "$1")
  (( g >= floor )) || die "$2 is $1, below Setup's ${floor} GB floor (GlobalMinDiskGiB)"
}

resolve=$(sed -n '/^resolve_edition() {$/,/^}$/p' "$SRC")
[[ -n $resolve ]] || die "resolve_edition not found in build-qcow2.sh"
disk() { # disk EDITION TOKEN WEIGHTS DEV -> DISK_SIZE
  bash -c "set -euo pipefail; die() { echo \"\$*\" >&2; exit 1; }; log() { :; }
    EDITION='$1' TOKEN_FILE='$2' AI_WEIGHTS_DIR='$3' DEV_BUILD=$4 PRINT_ONLY=0
    $resolve
    resolve_edition; echo \"\$DISK_SIZE\""
}
atleast "$(disk community tok w 0)" "the Community edition DISK_SIZE"
atleast "$(disk "" "" "" 1)" "the dev build (no --edition) DISK_SIZE"

packer_default=$(sed -n '/^variable "disk_size" {$/,/^}$/s/^ *default *= *"\([^"]*\)".*/\1/p' "$PACKER")
[[ -n $packer_default ]] || die "disk_size default not found in packer.pkr.hcl"
atleast "$packer_default" "packer.pkr.hcl disk_size default"

if [[ $have_docs -eq 0 ]]; then
  echo 'SKIP guide figures: docs/release-notes/ is not in this tree (the public copy carries no private docs)'
  echo "test_community_disk_floor: OK (floor ${floor} GB; guide figures skipped)"
  exit 0
fi

# The guide: in every sentence about the disk (or a qemu-img command), each size figure that is not RAM.
# Sentences end at '.' or ';' (bold markers allowed) before a space.
figures=$(sed 's/\([.;]\**\) /\1\n/g' "$GUIDE" | grep -Ei 'disk|qemu-img' |
  grep -Eo '[0-9]+(\.[0-9]+)? ?(GB|GiB|TB|G|T)\b( RAM)?' | grep -v 'RAM$' || true)
[[ -n $figures ]] || die "no disk figure found in INSTALL-COMMUNITY.md"
while IFS= read -r fig; do
  n=${fig%%[ A-Za-z]*}; unit=${fig##*[0-9 ]}
  [[ $n =~ ^[0-9]+$ ]] || die "INSTALL-COMMUNITY.md disk figure '$fig' is not a whole size"
  case "$unit" in GB|GiB|G) sz="${n}G" ;; TB|T) sz="${n}T" ;; esac
  atleast "$sz" "INSTALL-COMMUNITY.md disk figure '$fig'"
done <<<"$figures"

echo "test_community_disk_floor: OK (floor ${floor} GB)"
