#!/usr/bin/env bash
# Offline / stub signing of a release artifact blob with cosign (F-024).
#
# CI and tests use a throwaway key only. The real release private key lives on a
# hardware token on an air-gapped signing host — never in GitHub Actions, never
# in this repository. See docs/ops/supply-chain-signing.md.
set -euo pipefail

die() { printf 'sign-release-blob: %s\n' "$*" >&2; exit 1; }
log() { printf 'sign-release-blob: %s\n' "$*" >&2; }

KEY=""
ARTIFACT=""
SIGNATURE=""
BUNDLE=""

usage() {
  cat <<'EOF'
Usage: sign-release-blob.sh --key PATH --artifact PATH --signature PATH [--bundle PATH]

Signs ARTIFACT with cosign (key-based, no Fulcio, no transparency-log upload).
Requires cosign on PATH. Refuses when AMASTAN_RELEASE_SIGNING=forbid, when the
resolved --key path is under /run (follows symlinks; blocks //run, /./run, …),
or when the CI stub override (empty AMASTAN_RELEASE_SIGNING) is used without a
throwaway key under AMASTAN_RELEASE_SIGNING_STUB_DIR (mktemp -d from that step).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --key) shift; KEY=${1:?}; shift ;;
    --artifact) shift; ARTIFACT=${1:?}; shift ;;
    --signature) shift; SIGNATURE=${1:?}; shift ;;
    --bundle) shift; BUNDLE=${1:?}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $KEY && -n $ARTIFACT && -n $SIGNATURE ]] || die "--key, --artifact and --signature are required"
# Never soft-pass in CI if someone tries to wire a release key into Actions.
if [[ ${AMASTAN_RELEASE_SIGNING:-} == forbid ]]; then
  die "AMASTAN_RELEASE_SIGNING=forbid: refusing to sign (CI must not hold the release key)"
fi
# CI stub override: AMASTAN_RELEASE_SIGNING is set but empty. Bind signing to the
# throwaway key tree the stub step created with mktemp (not an arbitrary /tmp key).
if [[ ${AMASTAN_RELEASE_SIGNING+set} == set && -z $AMASTAN_RELEASE_SIGNING ]]; then
  [[ -n ${AMASTAN_RELEASE_SIGNING_STUB_DIR:-} ]] \
    || die "stub override: AMASTAN_RELEASE_SIGNING_STUB_DIR is required (mktemp -d from the stub step)"
  [[ -d $AMASTAN_RELEASE_SIGNING_STUB_DIR ]] \
    || die "stub override: AMASTAN_RELEASE_SIGNING_STUB_DIR is not a directory: $AMASTAN_RELEASE_SIGNING_STUB_DIR"
fi
# Resolve --key (follow symlinks; canonicalize //, /./, ..) before the /run custody check.
resolve_key_path() {
  local p=$1
  if command -v realpath >/dev/null 2>&1; then
    realpath -m -- "$p"
    return 0
  fi
  if command -v readlink >/dev/null 2>&1; then
    readlink -f -- "$p" 2>/dev/null && return 0
  fi
  die "cannot resolve --key path (need realpath -m or readlink -f): $p"
}
KEY_RESOLVED=$(resolve_key_path "$KEY")
# Refuse production runtime paths under /run after resolution (blocks //run, /./run,
# /run/../run, relative paths, and outside-symlinks into /run).
case "$KEY_RESOLVED" in
  /run|/run/*)
    die "--key resolves under /run ($KEY_RESOLVED): refusing to sign (CI must not use production key paths)"
    ;;
esac
if [[ ${AMASTAN_RELEASE_SIGNING+set} == set && -z $AMASTAN_RELEASE_SIGNING ]]; then
  stub_root=$(resolve_key_path "$AMASTAN_RELEASE_SIGNING_STUB_DIR")
  case "$KEY_RESOLVED" in
    "$stub_root"|"$stub_root"/*) ;;
    *)
      die "stub override: --key must be under the throwaway mktemp dir created by this step ($stub_root); got $KEY_RESOLVED"
      ;;
  esac
fi
[[ -f $KEY ]] || die "private key not found: $KEY"
[[ -f $ARTIFACT ]] || die "artifact not found: $ARTIFACT"
command -v cosign >/dev/null 2>&1 || die "cosign not found on PATH"

mkdir -p "$(dirname "$SIGNATURE")"

args=(sign-blob --yes --tlog-upload=false --key "$KEY" --output-signature "$SIGNATURE")
if [[ -n $BUNDLE ]]; then
  mkdir -p "$(dirname "$BUNDLE")"
  args+=(--bundle "$BUNDLE")
fi
args+=("$ARTIFACT")

# COSIGN_PASSWORD may be empty for an unencrypted key; callers set it for encrypted keys.
cosign "${args[@]}"
[[ -s $SIGNATURE ]] || die "signature file empty after cosign: $SIGNATURE"
log "signed $ARTIFACT -> $SIGNATURE"
