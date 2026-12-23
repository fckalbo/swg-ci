#!/usr/bin/env bash
# Assemble an offline Amastan update bundle from export-images output + SBOM + cosign.
#
# Signing uses sign-release-blob.sh (offline host only). CI must never hold the
# release key. The appliance verifies against the pinned on-box public key
# (/etc/amastan/release/cosign.pub); RELEASE.pub in the bundle is informational.
set -euo pipefail

die() { printf 'build-update-bundle: %s\n' "$*" >&2; exit 1; }
log() { printf 'build-update-bundle: %s\n' "$*" >&2; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EXPORT_DIR=""
OUT_DIR=""
EDITION=""
RELEASE_VERSION=""
KEY=""
GIT_REF=""
MAKE_TAR=0

# W9 UPDATE-COMPOSE: watched files (image allowlist + compose or stack-start helper) an update must ship
# in config/ and list in the manifest's config_paths. W9-1 wires the copy, the manifest list and the
# guard that refuses a forgotten file; each wave adds the files it changes.
# shellcheck disable=SC2034 # read by the W9-1 bundle guard
UPDATE_CONFIG_PATHS=(
  # W9-2: the profiled metrics-push service and its WAL volume; the --profile metrics-push switch.
  docker-compose.yml
  scripts/release/lib-community-compose.sh
)

usage() {
  cat <<'EOF'
Usage: build-update-bundle.sh --export-dir DIR --out DIR --edition lite|community \
  --release-version VER [--git-ref REF] [--key PATH] [--tar]

Assembles amastan-update-<edition>-<version>.d/ with manifest.json (+ .sig),
images/, sbom/, wasm/, migrations/, optional agent/, and informational RELEASE.pub.

--tar also writes amastan-update-<edition>-<version>.tar: the same directory as one
POSIX pax tar (members relative to the bundle root, plain files and directories
only), the file System > Updates in the Admin UI accepts. The appliance checks
the signature inside it; the tar itself is only the container.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --export-dir) shift; EXPORT_DIR=${1:?}; shift ;;
    --out) shift; OUT_DIR=${1:?}; shift ;;
    --edition) shift; EDITION=${1:?}; shift ;;
    --release-version) shift; RELEASE_VERSION=${1:?}; shift ;;
    --git-ref) shift; GIT_REF=${1:?}; shift ;;
    --key) shift; KEY=${1:?}; shift ;;
    --tar) MAKE_TAR=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $EXPORT_DIR && -n $OUT_DIR && -n $EDITION && -n $RELEASE_VERSION ]] \
  || die "--export-dir, --out, --edition and --release-version are required"
[[ $EDITION == lite || $EDITION == community ]] || die "edition must be lite or community"
[[ -d $EXPORT_DIR ]] || die "export dir not found: $EXPORT_DIR"

EMIT="$REPO_ROOT/scripts/release/emit-release-sbom.py"
SIGN="$REPO_ROOT/scripts/release/sign-release-blob.sh"
[[ -f $EMIT ]] || die "missing $EMIT"
[[ -x $SIGN ]] || die "missing executable $SIGN"

BUNDLE="$OUT_DIR/amastan-update-${EDITION}-${RELEASE_VERSION}.d"
rm -rf "$BUNDLE"
mkdir -p "$BUNDLE"/{images,sbom,wasm,migrations,config,agent}

EXPORT_MANIFEST="$EXPORT_DIR/manifest.json"
SBOM_INPUT=$(mktemp)
LISTED_FILE=$(mktemp)
trap 'rm -f "$SBOM_INPUT" "$SBOM_INPUT.images" "$LISTED_FILE"' EXIT

# Copy image tarballs from export-images layout (bundle_format 2).
if [[ -d $EXPORT_DIR/images ]]; then
  IMAGE_SRC=$EXPORT_DIR/images
else
  IMAGE_SRC=$EXPORT_DIR
fi
if [[ -f $EXPORT_MANIFEST ]]; then
  # The export manifest decides which images ship: only the files it lists are copied (and so hashed
  # and signed into members). Anything else in the export directory stays out of the bundle.
  python3 - "$EXPORT_MANIFEST" "$LISTED_FILE" <<'PY' || die "export manifest refused: $EXPORT_MANIFEST"
import json, os, sys
manifest, out = sys.argv[1:3]
try:
    export = json.load(open(manifest, encoding="utf-8"))
except (OSError, ValueError) as e:
    raise SystemExit(f"build-update-bundle: export manifest unreadable: {e}")
rows = export.get("images") if isinstance(export, dict) else None
if not isinstance(rows, list) or not rows:
    raise SystemExit("build-update-bundle: export manifest lists no images")
names = []
owner = {}  # bundle basename -> image ref of the first row naming it
for img in rows:
    if not isinstance(img, dict):
        raise SystemExit(f"build-update-bundle: export manifest row is not an object: {img!r}")
    blob = str(img.get("bundle") or "").strip()
    base = os.path.basename(blob)
    if not base or base in (".", "..") or "\n" in base or "\0" in base:
        raise SystemExit(f"build-update-bundle: export manifest row has a bad bundle name: {img!r}")
    ref = str(img.get("image") or img.get("name") or "").strip()
    if base in owner and owner[base] != ref:
        # One tarball claimed by two image names: do not guess which one it carries.
        raise SystemExit(
            f"build-update-bundle: export manifest names {base} for two images: {owner[base]!r} and {ref!r}"
        )
    owner.setdefault(base, ref)
    if base not in names:
        names.append(base)
with open(out, "w", encoding="utf-8") as f:
    f.write("".join(n + "\0" for n in names))
PY
  mapfile -d '' LISTED <"$LISTED_FILE"
  ((${#LISTED[@]} > 0)) || die "export manifest lists no images"
  for blob in "${LISTED[@]}"; do
    [[ -f $IMAGE_SRC/$blob && ! -L $IMAGE_SRC/$blob ]] \
      || die "export manifest names $blob, missing from the export ($IMAGE_SRC)"
    # A zero-byte tarball is an interrupted export, not an image: never hash and sign it.
    [[ -s $IMAGE_SRC/$blob ]] || die "export manifest names $blob, which is 0 bytes (broken export)"
    cp -a "$IMAGE_SRC/$blob" "$BUNDLE/images/$blob"
  done
elif [[ -d $EXPORT_DIR/images ]]; then
  cp -a "$EXPORT_DIR"/images/. "$BUNDLE/images/"
elif compgen -G "$EXPORT_DIR"/*.tar.zst >/dev/null; then
  cp -a "$EXPORT_DIR"/*.tar.zst "$BUNDLE/images/"
else
  die "no images found under $EXPORT_DIR"
fi

# Wasm: prefer export tree, else committed artifact path if present.
if [[ -f $EXPORT_DIR/wasm/my_wasm_filter.wasm ]]; then
  cp -a "$EXPORT_DIR/wasm/my_wasm_filter.wasm" "$BUNDLE/wasm/"
elif [[ -f $REPO_ROOT/config/my_wasm_filter.wasm ]]; then
  cp -a "$REPO_ROOT/config/my_wasm_filter.wasm" "$BUNDLE/wasm/"
fi

# Optional agent bytes (never applied by round-2 update).
if [[ -d $EXPORT_DIR/agent ]]; then
  cp -a "$EXPORT_DIR/agent/." "$BUNDLE/agent/"
fi

GIT_REF=${GIT_REF:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)}
[[ -n $GIT_REF ]] || die "git-ref required (pass --git-ref)"

# Build SBOM input from image digests when export manifest exists.
python3 - "$EXPORT_MANIFEST" "$SBOM_INPUT" "$RELEASE_VERSION" "$GIT_REF" "$BUNDLE" <<'PY'
import hashlib, json, os, sys, pathlib
export_manifest, out_path, release_version, git_ref, bundle = sys.argv[1:6]

def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

# The updater checks every image as the SHA-256 of its bundle file (manifest.go VerifyMemberDigests) and
# docker-loads it. export-images.sh (bundle_format 2, lib-export-image-bundle.py) writes rows
# {"image": ref, "bundle": "<stem>.tar.zst", "digest": "sha256:<registry digest>" | "tag:<tag>" | null}:
# the export digest is not a file hash, so each image's digest here is the hash of the copied file.
images = []
export = {}
if os.path.isfile(export_manifest):
    export = json.load(open(export_manifest, encoding="utf-8"))
    for img in export.get("images") or []:
        name = str(img.get("image") or img.get("name") or "").strip()
        blob = os.path.basename(str(img.get("bundle") or "").strip())
        if not name or not blob:
            raise SystemExit(f"build-update-bundle: export manifest row needs image and bundle: {img}")
        rel = f"images/{blob}"
        if any(i["bundle"] == rel for i in images):
            # Same file listed twice for the same image (the listing step refuses two names): one row,
            # so the updater loads the tarball once.
            continue
        path = pathlib.Path(bundle) / rel
        if not path.is_file():
            raise SystemExit(f"build-update-bundle: export manifest names {blob}, missing from the export")
        images.append({"name": name, "digest": "sha256:" + sha256_file(path), "bundle": rel})
    if not images:
        raise SystemExit("build-update-bundle: export manifest lists no images")
if not images:
    # Digest each tarball as sha256 of file contents (fixture / incomplete export).
    img_dir = pathlib.Path(bundle) / "images"
    for p in sorted(img_dir.glob("*")):
        if not p.is_file():
            continue
        images.append({"name": f"amastan/{p.stem}", "digest": "sha256:" + sha256_file(p), "bundle": f"images/{p.name}"})
doc = {"release_tag": release_version, "git_ref": git_ref, "images": [
    {"name": i["name"], "digest": i["digest"]} for i in images
]}
wasm = pathlib.Path(bundle) / "wasm" / "my_wasm_filter.wasm"
if wasm.is_file():
    doc.setdefault("inputs", []).append({
        "name": "config/my_wasm_filter.wasm",
        "digest": "sha256:" + sha256_file(wasm),
    })
json.dump(doc, open(out_path, "w", encoding="utf-8"), indent=2)
# Stash image list for manifest builder
json.dump(images, open(out_path + ".images", "w", encoding="utf-8"))
PY

python3 "$EMIT" --input "$SBOM_INPUT" --out-dir "$BUNDLE/sbom" --formats cyclonedx,spdx \
  || die "emit-release-sbom failed"
# Normalise SBOM filenames
if [[ -f $BUNDLE/sbom/sbom.cyclonedx.json ]]; then
  mv "$BUNDLE/sbom/sbom.cyclonedx.json" "$BUNDLE/sbom/cyclonedx.json"
fi
if [[ -f $BUNDLE/sbom/sbom.spdx.json ]]; then
  mv "$BUNDLE/sbom/sbom.spdx.json" "$BUNDLE/sbom/spdx.json"
fi

# Round 2: zero irreversible migrations.
printf '%s\n' '[]' >"$BUNDLE/migrations/manifest.json"

# Informational pubkey fingerprint file (never used to verify).
if [[ -n ${KEY:-} && -f ${KEY%.key}.pub ]]; then
  cp -a "${KEY%.key}.pub" "$BUNDLE/RELEASE.pub"
elif [[ -f $REPO_ROOT/tests/fixtures/supply-chain/cosign-stub.pub ]]; then
  # CI/stub builds only — real appliances pin a different on-box key.
  printf 'ci-stub-informational\n' >"$BUNDLE/RELEASE.pub"
else
  printf 'release-pub-informational\n' >"$BUNDLE/RELEASE.pub"
fi

python3 - "$BUNDLE" "$RELEASE_VERSION" "$GIT_REF" "$EDITION" "$SBOM_INPUT.images" <<'PY'
import hashlib, json, os, sys, pathlib, datetime
bundle, release_version, git_ref, edition, images_path = sys.argv[1:6]
images = json.load(open(images_path, encoding="utf-8"))
root = pathlib.Path(bundle)

def sha256(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

members = {}
size = 0
for p in root.rglob("*"):
    if not p.is_file():
        continue
    rel = str(p.relative_to(root)).replace("\\", "/")
    if rel in ("manifest.json", "manifest.json.sig"):
        continue
    members[rel] = sha256(p)
    size += p.stat().st_size

img_entries = []
for img in images:
    bundle_rel = img.get("bundle")
    if not bundle_rel:
        # match by digest file content
        dig = img["digest"].removeprefix("sha256:")
        for rel, hx in members.items():
            if rel.startswith("images/") and hx == dig:
                bundle_rel = rel
                break
    if not bundle_rel:
        raise SystemExit(f"cannot map image blob for {img}")
    img_entries.append({"name": img["name"], "digest": img["digest"], "bundle": bundle_rel})

wasm_path = "wasm/my_wasm_filter.wasm"
wasm = None
if (root / wasm_path).is_file():
    wasm = {"sha256": members[wasm_path], "path": wasm_path}

agent = None
agent_files = [r for r in members if r.startswith("agent/") and r != "agent/"]
if agent_files:
    # directory marker only
    agent = {"present": True, "path": "agent/"}

man = {
    "release_version": release_version,
    "git_ref": git_ref,
    "edition": edition,
    "layout": "standard",
    "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "images": img_entries,
    "config_paths": [],
    "wasm": wasm,
    "sbom": [r for r in ("sbom/cyclonedx.json", "sbom/spdx.json") if r in members],
    "migrations": [],  # round 2: zero irreversible; empty list of steps
    "agent_package": agent,
    "size_bytes": size,
    "members": members,
}
(root / "manifest.json").write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
print(f"build-update-bundle: wrote manifest {root / 'manifest.json'}", file=sys.stderr)
PY

if [[ -n ${KEY:-} ]]; then
  "$SIGN" --key "$KEY" --artifact "$BUNDLE/manifest.json" --signature "$BUNDLE/manifest.json.sig" \
    || die "sign failed"
else
  log "WARNING: --key not set; manifest.json.sig not written (unsigned bundle)"
fi

log "wrote $BUNDLE"
printf '%s\n' "$BUNDLE"

if [[ $MAKE_TAR -eq 1 ]]; then
  TAR_OUT="$OUT_DIR/amastan-update-${EDITION}-${RELEASE_VERSION}.tar"
  # The Admin UI upload accepts POSIX ustar/pax only, regular files and directories only
  # (sidecar/app/update_upload.py, appliance-cli/internal/agent/update.go).
  if find "$BUNDLE" ! -type f ! -type d | grep -q .; then
    die "bundle holds something other than plain files and directories; refusing --tar"
  fi
  rm -f "$TAR_OUT"
  tar --format=pax --pax-option=delete=atime,delete=ctime --sort=name \
    --owner=0 --group=0 --numeric-owner -C "$BUNDLE" -cf "$TAR_OUT" . \
    || die "tar failed"
  log "wrote $TAR_OUT"
  printf '%s\n' "$TAR_OUT"
fi
