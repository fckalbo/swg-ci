#!/usr/bin/env bash
# W4-S / F-024: stub-sign → verify passes; tampered blob fails verify.
# CI never holds the release key; this uses a throwaway cosign keypair only.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SIGN="$REPO_ROOT/scripts/release/sign-release-blob.sh"
VERIFY="$REPO_ROOT/scripts/release/verify-release-signature.sh"
FIXTURE_PUB="$REPO_ROOT/tests/fixtures/supply-chain/cosign-stub.pub"

die() { printf 'test_sign_verify_release_blob: %s\n' "$*" >&2; exit 1; }

[[ -x $SIGN ]] || die "missing executable $SIGN"
[[ -x $VERIFY ]] || die "missing executable $VERIFY"
[[ -f $FIXTURE_PUB ]] || die "missing fixture public key $FIXTURE_PUB"

command -v cosign >/dev/null 2>&1 || die "cosign required on PATH for stub signing tests"

# When CI clears forbid for the stub step, keys must live under the step's mktemp dir.
if [[ -n ${AMASTAN_RELEASE_SIGNING_STUB_DIR:-} ]]; then
  [[ -d $AMASTAN_RELEASE_SIGNING_STUB_DIR ]] \
    || die "AMASTAN_RELEASE_SIGNING_STUB_DIR is not a directory: $AMASTAN_RELEASE_SIGNING_STUB_DIR"
  tmpdir=$(mktemp -d -p "$AMASTAN_RELEASE_SIGNING_STUB_DIR")
else
  tmpdir=$(mktemp -d)
fi
RUN_KEY_DIR=/run/amastan-w4s-sign-probe
cleanup() {
  sudo -n rm -rf "$RUN_KEY_DIR" 2>/dev/null || true
  rm -rf "$tmpdir"
}
trap cleanup EXIT

# Generate a throwaway keypair (never the release key). Password is test-only.
export COSIGN_PASSWORD=w4s-test-only
cosign generate-key-pair --output-key-prefix "$tmpdir/stub" >/dev/null
[[ -f $tmpdir/stub.key && -f $tmpdir/stub.pub ]] || die "cosign generate-key-pair failed"

printf 'amastan-release-artifact-v1\n' >"$tmpdir/artifact.bin"
"$SIGN" --key "$tmpdir/stub.key" --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/artifact.bin.sig" \
  || die "sign-release-blob failed for clean artifact"

"$VERIFY" --key "$tmpdir/stub.pub" --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/artifact.bin.sig" \
  || die "verify should pass for untampered artifact"

# Tamper the blob; verify must fail (non-zero).
printf 'amastan-release-artifact-TAMPERED\n' >"$tmpdir/artifact.bin"
set +e
"$VERIFY" --key "$tmpdir/stub.pub" --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/artifact.bin.sig"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "verify must fail after artifact tamper (got exit 0)"

# Wrong key must fail.
cosign generate-key-pair --output-key-prefix "$tmpdir/other" >/dev/null
printf 'amastan-release-artifact-v1\n' >"$tmpdir/artifact.bin"
"$SIGN" --key "$tmpdir/stub.key" --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/artifact.bin.sig"
set +e
"$VERIFY" --key "$tmpdir/other.pub" --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/artifact.bin.sig"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "verify must fail with the wrong public key (got exit 0)"

# Scripts must refuse a missing key path (never soft-pass).
set +e
"$VERIFY" --key "$tmpdir/missing.pub" --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/artifact.bin.sig"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "verify must fail when public key is missing"

# Fixture pub must refuse a blob signed by another (throwaway) key — uses cosign-stub.pub.
printf 'amastan-release-artifact-v1\n' >"$tmpdir/artifact.bin"
"$SIGN" --key "$tmpdir/stub.key" --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/artifact.bin.sig" \
  || die "re-sign for fixture-pub check failed"
set +e
"$VERIFY" --key "$FIXTURE_PUB" --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/artifact.bin.sig"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "verify against cosign-stub.pub must fail for a blob signed by another key (got exit 0)"

# AMASTAN_RELEASE_SIGNING=forbid must refuse (CI custody guard).
set +e
out=$(AMASTAN_RELEASE_SIGNING=forbid "$SIGN" --key "$tmpdir/stub.key" \
  --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/forbid.sig" 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "sign must refuse when AMASTAN_RELEASE_SIGNING=forbid (got exit 0)"
printf '%s\n' "$out" | grep -q 'AMASTAN_RELEASE_SIGNING=forbid' \
  || die "expected forbid message in signer output"

# --key under /run must refuse with a clear runtime-path message (not merely "not found").
set +e
out=$("$SIGN" --key /run/secrets/release.key \
  --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/run.sig" 2>&1)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "sign must refuse --key under /run (got exit 0)"
if ! printf '%s\n' "$out" | grep -qiE '/run|runtime path'; then
  die "expected /run or runtime-path refusal message, got: $out"
fi
if printf '%s\n' "$out" | grep -qi 'private key not found'; then
  die "/run refusal must not be a mere missing-file error: $out"
fi

# Place a real throwaway key under /run so bypasses that still reach cosign are observable.
# (Canonical /run is not user-writable without root; this probe needs sudo -n.)
if ! sudo -n mkdir -p "$RUN_KEY_DIR" 2>/dev/null; then
  die "need sudo -n to place a throwaway key under /run for path-bypass probes"
fi
sudo -n cp "$tmpdir/stub.key" "$RUN_KEY_DIR/release.key"
sudo -n chmod a+r "$RUN_KEY_DIR/release.key"
RUN_KEY="$RUN_KEY_DIR/release.key"
printf 'amastan-release-artifact-v1\n' >"$tmpdir/artifact.bin"

assert_run_refused() {
  local label=$1
  local keypath=$2
  local out rc
  local sig=$tmpdir/bypass.sig
  rm -f "$sig"
  set +e
  out=$("$SIGN" --key "$keypath" --artifact "$tmpdir/artifact.bin" \
    --signature "$sig" 2>&1)
  rc=$?
  set -e
  [[ $rc -ne 0 ]] || die "$label: sign must refuse (got exit 0); output: $out"
  if ! printf '%s\n' "$out" | grep -qiE '/run|runtime path'; then
    die "$label: expected /run or runtime-path refusal, got: $out"
  fi
  if printf '%s\n' "$out" | grep -qi 'private key not found'; then
    die "$label: refusal must not be a mere missing-file error: $out"
  fi
  if [[ -e $sig ]]; then
    die "$label: signature file must not be written on refusal"
  fi
}

assert_run_refused '//run path' "//run/amastan-w4s-sign-probe/release.key"
assert_run_refused '/./run path' "/./run/amastan-w4s-sign-probe/release.key"
assert_run_refused '/run/../run path' "/run/../run/amastan-w4s-sign-probe/release.key"

# Relative path that resolves under /run.
set +e
out=$(
  cd / && "$SIGN" --key "run/amastan-w4s-sign-probe/release.key" \
    --artifact "$tmpdir/artifact.bin" --signature "$tmpdir/rel.sig" 2>&1
)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "relative /run path: sign must refuse (got exit 0); output: $out"
printf '%s\n' "$out" | grep -qiE '/run|runtime path' \
  || die "relative /run path: expected /run or runtime-path refusal, got: $out"
printf '%s\n' "$out" | grep -qi 'private key not found' \
  && die "relative /run path: refusal must not be a mere missing-file error: $out"

# Symlink whose string is outside /run but target is under /run — must not sign.
ln -sfn "$RUN_KEY" "$tmpdir/outside-to-run.key"
assert_run_refused 'symlink into /run' "$tmpdir/outside-to-run.key"

# P3: empty AMASTAN_RELEASE_SIGNING (CI stub override) must bind to a throwaway
# key created by the stub step (mktemp dir). A key outside that dir must not sign.
mkdir -p "$tmpdir/not-used"
set +e
out=$(
  AMASTAN_RELEASE_SIGNING='' \
  AMASTAN_RELEASE_SIGNING_STUB_DIR=$tmpdir/not-used \
  "$SIGN" --key "$tmpdir/stub.key" --artifact "$tmpdir/artifact.bin" \
    --signature "$tmpdir/stub-bind.sig" 2>&1
)
rc=$?
set -e
# Key is outside STUB_DIR → must refuse.
[[ $rc -ne 0 ]] || die "stub override must refuse a key outside the step mktemp dir (got exit 0)"
printf '%s\n' "$out" | grep -qiE 'stub|throwaway|mktemp|STUB' \
  || die "expected stub-binding refusal message, got: $out"

# Empty override with no STUB_DIR must refuse (binding required).
set +e
out=$(
  AMASTAN_RELEASE_SIGNING='' \
  env -u AMASTAN_RELEASE_SIGNING_STUB_DIR \
  "$SIGN" --key "$tmpdir/stub.key" --artifact "$tmpdir/artifact.bin" \
    --signature "$tmpdir/stub-nobind.sig" 2>&1
)
rc=$?
set -e
[[ $rc -ne 0 ]] || die "stub override without STUB_DIR must refuse (got exit 0)"

# Empty override + key inside STUB_DIR must still be able to sign.
stub_only=$(mktemp -d)
cp "$tmpdir/stub.key" "$stub_only/step.key"
cp "$tmpdir/stub.pub" "$stub_only/step.pub"
set +e
AMASTAN_RELEASE_SIGNING='' AMASTAN_RELEASE_SIGNING_STUB_DIR=$stub_only \
  "$SIGN" --key "$stub_only/step.key" --artifact "$tmpdir/artifact.bin" \
  --signature "$tmpdir/stub-ok.sig"
rc=$?
set -e
[[ $rc -eq 0 ]] || die "stub override must allow the throwaway key created under STUB_DIR"
rm -rf "$stub_only"

printf 'test_sign_verify_release_blob: OK\n'
