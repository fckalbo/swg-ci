#!/usr/bin/env bash
# W4-U §7.1 shell coverage: verify OK, refuse tampered, refuse stub key when pinned differs,
# refuse irreversible migration, build-update-bundle smoke.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BUILD="$REPO_ROOT/scripts/release/build-update-bundle.sh"
SIGN="$REPO_ROOT/scripts/release/sign-release-blob.sh"
VERIFY="$REPO_ROOT/scripts/release/verify-release-signature.sh"

die() { printf 'test_update_verify_refuse: %s\n' "$*" >&2; exit 1; }

[[ -x $BUILD ]] || die "missing $BUILD"
[[ -x $SIGN ]] || die "missing $SIGN"
command -v cosign >/dev/null 2>&1 || die "cosign required"
command -v go >/dev/null 2>&1 || die "go required"

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
export COSIGN_PASSWORD=w4u-shell-test
cosign generate-key-pair --output-key-prefix "$tmpdir/box" >/dev/null
cosign generate-key-pair --output-key-prefix "$tmpdir/stub" >/dev/null

# Minimal export tree for the bundle builder.
mkdir -p "$tmpdir/export/images" "$tmpdir/export/wasm"
printf 'image-bytes-v1\n' >"$tmpdir/export/images/sidecar.tar.zst"
printf 'wasm\n' >"$tmpdir/export/wasm/my_wasm_filter.wasm"
python3 - "$tmpdir/export/manifest.json" <<'PY'
import hashlib, json, pathlib, sys
p = pathlib.Path(sys.argv[1])
blob = (p.parent / "images/sidecar.tar.zst").read_bytes()
dig = "sha256:" + hashlib.sha256(blob).hexdigest()
json.dump({
  "release_tag": "1.1.0",
  "git_ref": "abc",
  "bundle_format": 2,
  "images": [{"name": "amastan/sidecar", "digest": dig, "bundle": "images/sidecar.tar.zst"}],
}, open(p, "w", encoding="utf-8"), indent=2)
PY

bundle=$("$BUILD" --export-dir "$tmpdir/export" --out "$tmpdir/out" \
  --edition lite --release-version 1.1.0 --git-ref abc --key "$tmpdir/box.key")
[[ -d $bundle ]] || die "bundle missing"
[[ -f $bundle/manifest.json && -f $bundle/manifest.json.sig ]] || die "manifest/sig missing"
[[ -f $bundle/RELEASE.pub ]] || die "RELEASE.pub missing (informational)"

# Verify OK against the box key.
"$VERIFY" --key "$tmpdir/box.pub" --artifact "$bundle/manifest.json" --signature "$bundle/manifest.json.sig" \
  || die "verify should pass with matching key"

# Stub key must fail when pinned key is the box key (CTO ruling 4).
set +e
"$VERIFY" --key "$tmpdir/stub.pub" --artifact "$bundle/manifest.json" --signature "$bundle/manifest.json.sig"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "stub key must not verify a box-signed manifest"

# Tamper member → Go unit suite covers digest mismatch; here flip signature verify by tampering manifest.
printf 'x' >>"$bundle/manifest.json"
set +e
"$VERIFY" --key "$tmpdir/box.pub" --artifact "$bundle/manifest.json" --signature "$bundle/manifest.json.sig"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "tampered manifest must fail verify"

# Round-2 irreversible gate is covered by go test TestRefuseIrreversibleMigration.
cd "$REPO_ROOT/appliance-cli"
GOTOOLCHAIN=go1.23.6 go test ./internal/update/ -count=1 -run 'TestVerifyOK|TestRefuseTampered|TestRefuseStubKey|TestRefuseIrreversible|TestEditionMatrix|TestBootRecover' \
  || die "go update tests failed"

printf 'test_update_verify_refuse: OK\n'
