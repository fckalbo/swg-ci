#!/usr/bin/env bash
# Verify a cosign key-based signature on a release artifact blob (F-024).
#
# Used in CI against stub/fixture signatures. Production verification uses the
# published release public key (hardware-token ceremony). Never requires the
# private key. See docs/ops/supply-chain-signing.md.
set -euo pipefail

die() { printf 'verify-release-signature: %s\n' "$*" >&2; exit 1; }
log() { printf 'verify-release-signature: %s\n' "$*" >&2; }

KEY=""
ARTIFACT=""
SIGNATURE=""
BUNDLE=""

usage() {
  cat <<'EOF'
Usage: verify-release-signature.sh --key PATH --artifact PATH --signature PATH [--bundle PATH]

Verifies ARTIFACT against SIGNATURE with the given public key.
Offline key-based signatures (no tlog) are expected for Amastan release blobs.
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
[[ -f $KEY ]] || die "public key not found: $KEY"
[[ -f $ARTIFACT ]] || die "artifact not found: $ARTIFACT"
[[ -f $SIGNATURE ]] || die "signature not found: $SIGNATURE"
command -v cosign >/dev/null 2>&1 || die "cosign not found on PATH"

args=(verify-blob --key "$KEY" --signature "$SIGNATURE" --insecure-ignore-tlog=true)
if [[ -n $BUNDLE ]]; then
  [[ -f $BUNDLE ]] || die "bundle not found: $BUNDLE"
  args+=(--bundle "$BUNDLE")
fi
args+=("$ARTIFACT")

cosign "${args[@]}"
log "OK $ARTIFACT"
