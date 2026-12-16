#!/usr/bin/env bash
# test_amastan_ssh_gate.sh must leave the caller's working directory untouched (it wrote err.out,
# err2.out and err3.out there) and remove its own TMPDIR directory on exit.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ME=test_amastan_ssh_gate_cwd_clean
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

scratch=$(mktemp -d "${TMPDIR:-/tmp}/ssh-gate-cwd.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/cwd" "$scratch/tmp"
touch "$scratch/cwd/keep-me"

(cd "$scratch/cwd" && TMPDIR="$scratch/tmp" bash "$REPO_ROOT/tests/productization/test_amastan_ssh_gate.sh") \
  || die "test_amastan_ssh_gate.sh failed"

left=$(cd "$scratch/cwd" && find . -mindepth 1 ! -name keep-me -print | sort | tr '\n' ' ')
[[ -z $left ]] || die "wrote into the caller's working directory: $left"
[[ -e $scratch/cwd/keep-me ]] || die "removed a file it did not create from the working directory"
left=$(cd "$scratch/tmp" && find . -mindepth 1 -print | sort | tr '\n' ' ')
[[ -z $left ]] || die "left files under TMPDIR: $left"
echo "$ME: OK"
