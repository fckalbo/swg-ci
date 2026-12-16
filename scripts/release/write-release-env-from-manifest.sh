#!/usr/bin/env bash
# Write /etc/amastan/release.env from export manifest git_ref (bundle export tag, not source tree).
set -euo pipefail

MANIFEST=${1:?manifest.json path}
OUT=${2:-/etc/amastan/release.env}
GOBLIN_IMAGE_FILE=${3:-/opt/amastan/config/goblin/IMAGE}

die() { printf 'write-release-env: %s\n' "$*" >&2; exit 1; }

# Optional AMASTAN_RELEASE_VERSION (image build, W4-U): the installed release version the updater compares
# bundles against. Same grammar as appliance-cli update.parseReleaseVersion.
REL_VER=${AMASTAN_RELEASE_VERSION:-}
if [[ -n $REL_VER ]]; then
  [[ $REL_VER =~ ^[rR]?[0-9]+(\.[0-9]+){0,2}(\+[0-9]+)?$ ]] || die "AMASTAN_RELEASE_VERSION is not r<major>.<minor>.<patch>[+N]: $REL_VER"
fi

[[ -f $MANIFEST ]] || die "missing manifest: $MANIFEST"

MANIFEST_PATH="$MANIFEST" GOBLIN_IMAGE_FILE="$GOBLIN_IMAGE_FILE" REL_VER="$REL_VER" python3 - <<'PY' >"${OUT}.tmp"
import json
import os
import sys

manifest = os.environ["MANIFEST_PATH"]
goblin_file = os.environ.get("GOBLIN_IMAGE_FILE", "")
with open(manifest) as f:
    doc = json.load(f)
git_ref = (doc.get("git_ref") or "").strip()
if not git_ref:
    print("write-release-env: manifest missing git_ref", file=sys.stderr)
    sys.exit(1)

lines = [f"AMASTAN_PRODUCT_IMAGE_TAG={git_ref}"]
if os.environ.get("REL_VER"):
    lines.append(f"AMASTAN_RELEASE_VERSION={os.environ['REL_VER']}")

def from_manifest_images():
    out = {}
    for row in doc.get("images") or []:
        img = (row.get("image") or "").strip()
        if img.startswith("goblin-control:"):
            out["GOBLIN_CONTROL_IMAGE"] = img
        elif img.startswith("goblin-runner:"):
            out["GOBLIN_RUNNER_IMAGE"] = img
    return out

gob = from_manifest_images()
if goblin_file and os.path.isfile(goblin_file):
    with open(goblin_file) as gf:
        for raw in gf:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k in ("GOBLIN_CONTROL_IMAGE", "GOBLIN_RUNNER_IMAGE", "GOBLIN_VENDORED_COMMIT") and v:
                gob[k] = v

for key in ("GOBLIN_CONTROL_IMAGE", "GOBLIN_RUNNER_IMAGE", "GOBLIN_VENDORED_COMMIT"):
    if key in gob:
        lines.append(f"{key}={gob[key]}")

print("\n".join(lines))
PY

parent=$(dirname "$OUT")
if [[ ! -d $parent ]]; then
  install -d -m 0755 "$parent"
else
  mkdir -p "$parent"
fi
install -m 0644 "${OUT}.tmp" "$OUT"
rm -f "${OUT}.tmp"
printf 'write-release-env: wrote %s\n' "$OUT" >&2