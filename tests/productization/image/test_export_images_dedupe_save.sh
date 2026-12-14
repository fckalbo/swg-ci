#!/usr/bin/env bash
# export-images must docker save each unique image reference exactly once.
# Rule 9: inject a fake docker on PATH and a stub verify-image-digests.sh in a temp
# copy of the tree — never AMASTAN_EXPORT_* product switches.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_export_images_dedupe_save
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }
OUT=$(mktemp -d)
SAVE_LOG=$(mktemp)
TREE=$(mktemp -d)
FAKE_BIN=$(mktemp -d)
trap 'rm -rf "$OUT" "$TREE" "$FAKE_BIN"; rm -f "$SAVE_LOG"' EXIT

STATUS_BEFORE=$(git -C "$REPO_ROOT" status --porcelain)
assert_checkout_unchanged() {
  local after
  after=$(git -C "$REPO_ROOT" status --porcelain)
  [[ $after == "$STATUS_BEFORE" ]] || die "checkout git status changed (was [$STATUS_BEFORE], now [$after])"
}

if ! command -v docker >/dev/null 2>&1; then
  if [[ ${AMASTAN_REQUIRE_LIVE:-} == 1 ]]; then
    printf '%s: FAIL: AMASTAN_REQUIRE_LIVE=1 but docker is missing\n' "$ME" >&2
    exit 1
  fi
  assert_checkout_unchanged
  printf '%s: SKIP (no docker)\n' "$ME"
  exit 0
fi

# Symlink farm of the repo with a stub verify-image-digests.sh and a real copy of export-images.
# Never link the checkout's bin/: writing a fake docker through that symlink dirties the tree.
for item in "$REPO_ROOT"/*; do
  bn=$(basename "$item")
  [[ $bn == scripts || $bn == bin ]] && continue
  ln -s "$item" "$TREE/$bn"
done
# Keep .git reachable for rev-parse when --ref is not enough for nested tools.
[[ -e $REPO_ROOT/.git ]] && ln -s "$REPO_ROOT/.git" "$TREE/.git" || true
mkdir -p "$TREE/scripts"
for item in "$REPO_ROOT/scripts"/*; do
  bn=$(basename "$item")
  [[ $bn == release ]] && continue
  ln -s "$item" "$TREE/scripts/$bn"
done
mkdir -p "$TREE/scripts/release"
for item in "$REPO_ROOT/scripts/release"/*; do
  bn=$(basename "$item")
  [[ $bn == verify-image-digests.sh ]] && continue
  ln -s "$item" "$TREE/scripts/release/$bn"
done
cat >"$TREE/scripts/release/verify-image-digests.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$TREE/scripts/release/verify-image-digests.sh"

REAL_DOCKER=$(command -v docker)
# Fake docker lives only under this test's temp bin/ (on PATH), never under TREE or the checkout.
cat >"$FAKE_BIN/docker" <<EOF
#!/usr/bin/env bash
set -euo pipefail
REAL_DOCKER=${REAL_DOCKER@Q}
case "\${1:-}" in
  compose)
    exec "\$REAL_DOCKER" "\$@"
    ;;
  image)
    if [[ "\${2:-}" == inspect ]]; then exit 0; fi
    ;;
  pull)
    exit 0
    ;;
  save)
    out="" img=""
    shift || true
    while [[ \$# -gt 0 ]]; do
      case "\$1" in
        -o) out=\${2:-}; shift 2 ;;
        *) img=\$1; shift ;;
      esac
    done
    : "\${AMASTAN_EXPORT_SAVE_LOG:?}"
    printf 'save\t%s\n' "\$img" >>"\$AMASTAN_EXPORT_SAVE_LOG"
    [[ -n \$out ]] && : >"\$out"
    exit 0
    ;;
  info)
    # lib-docker-image-bundle may probe the store; keep it quiet.
    exit 0
    ;;
esac
exec "\$REAL_DOCKER" "\$@"
EOF
chmod +x "$FAKE_BIN/docker"

export AMASTAN_EXPORT_SAVE_LOG="$SAVE_LOG"
REF=$(git -C "$REPO_ROOT" rev-parse HEAD)
if ! PATH="$FAKE_BIN:$PATH" "$TREE/scripts/release/export-images.sh" --ref "$REF" --output "$OUT" 2>&1; then
  printf '%s: export-images failed\n' "$ME" >&2
  exit 1
fi
[[ ! -e $REPO_ROOT/bin/docker ]] || die "fake docker was written into the checkout at bin/docker"

python3 - "$OUT/manifest.json" "$SAVE_LOG" <<'PY'
import json, sys, collections

manifest_path, save_log = sys.argv[1:3]
with open(manifest_path) as f:
    doc = json.load(f)
unique = len(doc.get("images") or [])
files = doc.get("bundle_file_count")
if files is None:
    import glob, os
    files = len(glob.glob(os.path.join(os.path.dirname(manifest_path), "*.tar.zst")))

saves = []
with open(save_log) as f:
    for ln in f:
        ln = ln.strip()
        if not ln.startswith("save\t"):
            continue
        saves.append(ln.split("\t", 1)[1])

counts = collections.Counter(saves)
dupes = [img for img, n in counts.items() if n > 1]
if dupes:
    print("duplicate docker save:", dupes[:5], file=sys.stderr)
    sys.exit(1)
if len(saves) != unique:
    print(f"save count {len(saves)} != manifest unique images {unique}", file=sys.stderr)
    sys.exit(1)
if files != unique:
    print(f"bundle files {files} != unique images {unique}", file=sys.stderr)
    sys.exit(1)
print("test_export_images_dedupe_save: OK")
PY
assert_checkout_unchanged
