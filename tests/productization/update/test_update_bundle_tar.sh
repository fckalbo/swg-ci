#!/usr/bin/env bash
# W4-U round 3: build-update-bundle.sh --tar writes the one file System > Updates accepts:
# a POSIX pax tar of the bundle root that passes the same streaming checks as the
# sidecar (sidecar/app/update_upload.py). A bundle holding a link is refused.
# No cosign needed: the unsigned bundle is only a container test (the appliance
# refuses it at Verify).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BUILD="$REPO_ROOT/scripts/release/build-update-bundle.sh"

die() { printf 'test_update_bundle_tar: %s\n' "$*" >&2; exit 1; }

[[ -x $BUILD ]] || die "missing $BUILD"
# Ruling W9-1 BASE-REF-TESTS: an explicit base this checkout resolves (its HEAD); the default
# base (scripts/release/update-base-ref) is a private commit a public or shallow copy lacks.
BASE_REF=$(git -C "$REPO_ROOT" rev-parse --verify HEAD)
command -v tar >/dev/null 2>&1 || die "tar required"

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

make_export() {
  local dir=$1
  mkdir -p "$dir/wasm"
  printf 'image-bytes-v1\n' >"$dir/amastan_sidecar_abc.tar.zst"
  printf 'wasm\n' >"$dir/wasm/my_wasm_filter.wasm"
  python3 - "$dir/manifest.json" <<'PY'
import json, sys
json.dump({
  "git_ref": "abc", "layout": "community-standard-lite", "bundle_format": 2, "image_count": 1,
  "images": [{"image": "amastan/sidecar:abc", "bundle": "amastan_sidecar_abc.tar.zst", "digest": "tag:abc",
              "size_bytes": 15, "services": ["sidecar-a"], "source": "compose"}],
}, open(sys.argv[1], "w", encoding="utf-8"), indent=2)
PY
}

make_export "$tmpdir/export"
# W9 item 7 round 2, Q-LITE (fail closed): a Lite bundle is refused (lite_frozen_incomplete) while the
# frozen Lite list misses a file the Lite compose reaches; nothing is written. The rest runs on Community.
set +e
"$BUILD" --export-dir "$tmpdir/export" --out "$tmpdir/out-lite" \
  --edition lite --release-version 1.1.0 --git-ref abc --base-ref "$BASE_REF" --tar >/dev/null 2>"$tmpdir/err-lite"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "--edition lite must be refused while the frozen Lite list is incomplete"
grep -q "lite_frozen_incomplete:" "$tmpdir/err-lite" || die "Lite refused for another reason: $(cat "$tmpdir/err-lite")"
[[ ! -e $tmpdir/out-lite ]] || [[ -z $(ls -A "$tmpdir/out-lite") ]] || die "the refused Lite build wrote into --out"
out=$("$BUILD" --export-dir "$tmpdir/export" --out "$tmpdir/out" \
  --edition community --release-version 1.1.0 --git-ref abc --base-ref "$BASE_REF" --tar 2>/dev/null)
tarball=$(printf '%s\n' "$out" | tail -n 1)
[[ $tarball == "$tmpdir/out/amastan-update-community-1.1.0.tar" ]] || die "unexpected tar path: $tarball"
[[ -f $tarball ]] || die "tar missing"

# Unsigned here, so add an empty .sig the way a signed build would carry one; the checker
# only looks at the container. Re-tar with the same options the builder uses.
bundle="$tmpdir/out/amastan-update-community-1.1.0.d"
: >"$bundle/manifest.json.sig"
tar --format=pax --pax-option=delete=atime,delete=ctime --sort=name \
  --owner=0 --group=0 --numeric-owner -C "$bundle" -cf "$tarball" .

python3 - "$REPO_ROOT" "$tarball" <<'PY' || die "builder tar refused by the upload checker"
import sys
sys.path.insert(0, sys.argv[1])
from sidecar.app.update_upload import TarStreamChecker
import tarfile
data = open(sys.argv[2], "rb").read()
c = TarStreamChecker()
for i in range(0, len(data), 4096):
    c.feed(data[i:i + 4096])
c.finish()
names = tarfile.open(sys.argv[2]).getnames()
assert "./manifest.json" in names and "./images/amastan_sidecar_abc.tar.zst" in names, names
PY

# A link inside the bundle: --tar refuses (the appliance would refuse it too).
make_export "$tmpdir/export2"
mkdir -p "$tmpdir/export2/agent"
printf 'agent\n' >"$tmpdir/export2/agent/setup.msi"
ln -s /etc/hostname "$tmpdir/export2/agent/evil"
set +e
"$BUILD" --export-dir "$tmpdir/export2" --out "$tmpdir/out2" \
  --edition community --release-version 1.1.0 --git-ref abc --base-ref "$BASE_REF" --tar >/dev/null 2>"$tmpdir/err"
rc=$?
set -e
[[ $rc -ne 0 ]] || die "--tar must refuse a bundle that holds a link"
grep -q "refusing --tar" "$tmpdir/err" || die "refused for another reason: $(cat "$tmpdir/err")"
[[ ! -f $tmpdir/out2/amastan-update-community-1.1.0.tar ]] || die "refused --tar still wrote a tar"

printf 'test_update_bundle_tar: OK\n'
