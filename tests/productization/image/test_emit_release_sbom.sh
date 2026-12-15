#!/usr/bin/env bash
# W4-S / F-024: SBOM emit parses; lists expected image/component ids from a fixture.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
EMIT="$REPO_ROOT/scripts/release/emit-release-sbom.py"
FIXTURE="$REPO_ROOT/tests/fixtures/supply-chain/release-images.fixture.json"

die() { printf 'test_emit_release_sbom: %s\n' "$*" >&2; exit 1; }

[[ -f $EMIT ]] || die "missing $EMIT"
[[ -f $FIXTURE ]] || die "missing fixture $FIXTURE"

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

python3 "$EMIT" --input "$FIXTURE" --out-dir "$tmpdir" --formats cyclonedx,spdx \
  || die "emit-release-sbom.py failed"

cdx="$tmpdir/sbom.cyclonedx.json"
spdx="$tmpdir/sbom.spdx.json"
[[ -f $cdx ]] || die "expected CycloneDX at $cdx"
[[ -f $spdx ]] || die "expected SPDX at $spdx"

python3 - "$cdx" "$spdx" "$FIXTURE" <<'PY' || die "SBOM content checks failed"
import json, sys

cdx_path, spdx_path, fixture_path = sys.argv[1:4]
fixture = json.load(open(fixture_path, encoding="utf-8"))
cdx = json.load(open(cdx_path, encoding="utf-8"))
spdx = json.load(open(spdx_path, encoding="utf-8"))

assert cdx.get("bomFormat") == "CycloneDX", cdx.get("bomFormat")
assert cdx.get("specVersion"), "missing CycloneDX specVersion"
components = cdx.get("components") or []
names = {c.get("name") for c in components}
for img in fixture["images"]:
    assert img["name"] in names, (img["name"], sorted(names))
    dig = img["digest"]
    assert any(
        (c.get("name") == img["name"])
        and dig in ((c.get("version") or "") + " " + " ".join(h.get("content", "") for h in (c.get("hashes") or [])))
        for c in components
    ), (img, components)

meta = cdx.get("metadata") or {}
comp = meta.get("component") or {}
assert fixture["release_tag"] in (comp.get("version") or meta.get("version") or ""), (meta, fixture["release_tag"])

assert spdx.get("spdxVersion", "").startswith("SPDX-"), spdx.get("spdxVersion")
pkgs = spdx.get("packages") or []
pkg_names = {p.get("name") for p in pkgs}
for img in fixture["images"]:
    assert img["name"] in pkg_names, (img["name"], sorted(pkg_names))
# Wasm / agent inputs noted
for inp in fixture.get("inputs") or []:
    assert inp["name"] in names or inp["name"] in pkg_names, inp["name"]
print("sbom-ok")
PY

# Missing input must fail (never a soft pass).
set +e
python3 "$EMIT" --input "$tmpdir/missing.json" --out-dir "$tmpdir/out2" --formats cyclonedx
rc=$?
set -e
[[ $rc -ne 0 ]] || die "emit must fail when input fixture is missing"

printf 'test_emit_release_sbom: OK\n'
