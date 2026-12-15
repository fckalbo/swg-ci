#!/usr/bin/env bash
# W4-S / F-064: Wasm rebuild hash equals committed wasm on a fixture path; mismatch fails.
# Does not rebuild the product filter here — uses fixtures so the gate logic is local-runnable.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
GATE="$REPO_ROOT/scripts/release/verify-wasm-byte-match.sh"
FIX="$REPO_ROOT/tests/fixtures/supply-chain"

die() { printf 'test_verify_wasm_byte_match: %s\n' "$*" >&2; exit 1; }

[[ -x $GATE ]] || die "missing executable $GATE"
[[ -f $FIX/wasm-committed.bin ]] || die "missing committed fixture"

# Match: committed == rebuild path → exit 0
"$GATE" --committed "$FIX/wasm-committed.bin" --rebuild "$FIX/wasm-rebuild-match.bin" \
  || die "gate must pass when fixture rebuild matches committed"

# Mismatch → non-zero
set +e
"$GATE" --committed "$FIX/wasm-committed.bin" --rebuild "$FIX/wasm-rebuild-mismatch.bin"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "gate must fail on deliberate mismatch (got exit 0)"

# Missing committed path → fail (never soft-pass)
set +e
"$GATE" --committed "$FIX/missing-committed.bin" --rebuild "$FIX/wasm-rebuild-match.bin"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "gate must fail when committed path is missing"

# Missing rebuild path → fail
set +e
"$GATE" --committed "$FIX/wasm-committed.bin" --rebuild "$FIX/missing-rebuild.bin"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "gate must fail when rebuild path is missing"

# --from-source mode without cargo must fail (PATH has bash/coreutils only).
# Soft-pass on missing toolchain is forbidden.
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
slim_bin="$tmpdir/slim-bin"
mkdir -p "$slim_bin"
# Enough to run the shell script; deliberately no cargo/rustc.
for cmd in bash sh cat mkdir mktemp rm cp ls dirname basename awk sha256sum cmp uname; do
  if command -v "$cmd" >/dev/null 2>&1; then
    ln -s "$(command -v "$cmd")" "$slim_bin/$cmd"
  fi
done
set +e
out=$(env PATH="$slim_bin" bash "$GATE" --committed "$FIX/wasm-committed.bin" --from-source \
  --repo-root "$REPO_ROOT" --output "$tmpdir/out.wasm" 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "gate --from-source must fail when cargo/toolchain is missing (got exit 0)"
printf '%s\n' "$out" | grep -qi 'cargo' || die "expected cargo-missing error, got: $out"

printf 'test_verify_wasm_byte_match: OK\n'
