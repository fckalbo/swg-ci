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
# Ruling W9-1 BASE-REF-TESTS: an explicit base this checkout resolves (its HEAD); the default
# base (scripts/release/update-base-ref) is a private commit a public or shallow copy lacks.
BASE_REF=$(git -C "$REPO_ROOT" rev-parse --verify HEAD)
[[ -x $SIGN ]] || die "missing $SIGN"
command -v cosign >/dev/null 2>&1 || die "cosign required"
command -v go >/dev/null 2>&1 || die "go required"

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
export COSIGN_PASSWORD=w4u-shell-test
cosign generate-key-pair --output-key-prefix "$tmpdir/box" >/dev/null
cosign generate-key-pair --output-key-prefix "$tmpdir/stub" >/dev/null

# Minimal export tree in the format export-images.sh writes (bundle_format 2, lib-export-image-bundle.py):
# tarballs at the export root, rows {"image", "bundle": "<file>", "digest": "tag:..." | registry digest}.
# (This fixture used invented fields before, so a real export crashed the builder unnoticed.)
mkdir -p "$tmpdir/export/wasm"
printf 'image-bytes-v1\n' >"$tmpdir/export/amastan_sidecar_abc.tar.zst"
printf 'wasm\n' >"$tmpdir/export/wasm/my_wasm_filter.wasm"
python3 - "$tmpdir/export/manifest.json" <<'PY'
import json, sys
json.dump({
  "git_ref": "abc",
  "layout": "community-standard-lite",
  "bundle_format": 2,
  "image_count": 1,
  "images": [{"image": "amastan/sidecar:abc", "bundle": "amastan_sidecar_abc.tar.zst", "digest": "tag:abc",
              "size_bytes": 15, "services": ["sidecar-a"], "source": "compose"}],
}, open(sys.argv[1], "w", encoding="utf-8"), indent=2)
PY

# W9 item 7 round 2, Q-LITE (fail closed): a Lite bundle is refused (lite_frozen_incomplete) while the
# frozen Lite list misses a file the Lite compose reaches. The checks below run on a Community bundle.
set +e
"$BUILD" --export-dir "$tmpdir/export" --out "$tmpdir/out-lite" \
  --edition lite --release-version 1.1.0 --git-ref abc --base-ref "$BASE_REF" --key "$tmpdir/box.key" >/dev/null 2>"$tmpdir/err-lite"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "--edition lite must be refused while the frozen Lite list is incomplete"
grep -q "lite_frozen_incomplete:" "$tmpdir/err-lite" || die "Lite refused for another reason: $(cat "$tmpdir/err-lite")"
bundle=$("$BUILD" --export-dir "$tmpdir/export" --out "$tmpdir/out" \
  --edition community --release-version 1.1.0 --git-ref abc --base-ref "$BASE_REF" --key "$tmpdir/box.key")
[[ -d $bundle ]] || die "bundle missing"
[[ -f $bundle/manifest.json && -f $bundle/manifest.json.sig ]] || die "manifest/sig missing"
[[ -f $bundle/RELEASE.pub ]] || die "RELEASE.pub missing (informational)"
python3 - "$bundle" <<'PY' || die "bundle manifest does not map the export image to its file hash"
import hashlib, json, pathlib, sys
b = pathlib.Path(sys.argv[1])
m = json.load(open(b / "manifest.json"))
want = "sha256:" + hashlib.sha256((b / "images/amastan_sidecar_abc.tar.zst").read_bytes()).hexdigest()
assert m["images"] == [{"name": "amastan/sidecar:abc", "digest": want, "bundle": "images/amastan_sidecar_abc.tar.zst"}], m["images"]
PY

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
