#!/usr/bin/env bash
# Goblin session catalog + control image refs — vendored third_party/goblin only.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/release/lib-goblin-vendor.sh
source "$REPO_ROOT/scripts/release/lib-goblin-vendor.sh"

die() { printf 'lib-goblin-catalog: %s\n' "$*" >&2; exit 1; }

amastan_goblin_read_image_file() {
  amastan_goblin_load_image_env
}

amastan_goblin_ref_release_ready() {
  amastan_goblin_image_env_matches_pin || return 1
  [[ -n "${GOBLIN_CONTROL_IMAGE:-}" ]] || return 1
  [[ -n "${GOBLIN_RUNNER_IMAGE:-}" ]] || return 1
  return 0
}

amastan_goblin_require_release_ref() {
  amastan_goblin_ref_release_ready || die "config/goblin/IMAGE must match third_party/goblin/PIN (GOBLIN_VENDORED_COMMIT + tag)"
}

amastan_goblin_catalog_path() {
  # AMASTAN_GOBLIN_EXPORT_CATALOG: the catalog the image actually runs. Free images
  # (Lite, Community) run config/packs/goblin-catalog-free.json (Firefox only); the
  # vendored catalog also lists Brave and Google Chrome, whose binaries must not be
  # redistributed in free images.
  local cat="${AMASTAN_GOBLIN_EXPORT_CATALOG:-$GOBLIN_VENDOR_CATALOG}"
  [[ -f "$cat" ]] || die "missing Goblin catalog: $cat"
  printf '%s\n' "$cat"
}

amastan_goblin_validate_pinned_catalog() {
  CATALOG_JSON="$(amastan_goblin_catalog_path)" python3 - <<'PY'
import json, os, re, sys
path = os.environ["CATALOG_JSON"]
with open(path) as f:
    doc = json.load(f)
hex64 = r"[a-f0-9]{64}"
for img in doc.get("images") or []:
    iid = (img.get("id") or "").lower()
    if iid == "tor-browser" or "tor" in iid:
        continue
    dig = (img.get("digest") or "").strip()
    repo = (img.get("repo") or "").strip()
    if not dig.startswith("sha256:") or len(dig) != len("sha256:") + 64:
        print(f"lib-goblin-catalog: missing/invalid digest for {iid}", file=sys.stderr)
        sys.exit(1)
    if not repo.startswith("ghcr.io/m1k1o/neko/"):
        print(f"lib-goblin-catalog: invalid Neko repo for {iid}: {repo}", file=sys.stderr)
        sys.exit(1)
inf = doc.get("infrastructure") or {}
turn = inf.get("coturn") or {}
td = (turn.get("digest") or "").strip()
if td and not re.match(rf"^sha256:{hex64}$", td):
    print("lib-goblin-catalog: invalid coturn digest", file=sys.stderr)
    sys.exit(1)
PY
}

# Prints one digest-pinned ref per line (Neko browsers + coturn from catalog; never tor).
amastan_goblin_catalog_images() {
  amastan_goblin_validate_pinned_catalog
  CATALOG_JSON="$(amastan_goblin_catalog_path)" python3 - <<'PY'
import json, os
with open(os.environ["CATALOG_JSON"]) as f:
    doc = json.load(f)
for img in doc.get("images") or []:
    iid = (img.get("id") or "").lower()
    if not iid or iid == "tor-browser" or "tor" in iid:
        continue
    dig = (img.get("digest") or "").strip()
    repo = (img.get("repo") or "").strip()
    if repo and dig.startswith("sha256:"):
        print(f"{repo}@{dig}")
turn = (doc.get("infrastructure") or {}).get("coturn") or {}
repo = (turn.get("repo") or "coturn/coturn").strip()
tag = (turn.get("tag") or "").strip()
dig = (turn.get("digest") or "").strip()
if repo and tag and dig.startswith("sha256:"):
    print(f"{repo}:{tag}@{dig}")
PY
}

amastan_goblin_control_image() {
  amastan_goblin_read_image_file
  amastan_goblin_require_release_ref
  printf '%s\n' "$GOBLIN_CONTROL_IMAGE"
}

amastan_goblin_runner_image() {
  amastan_goblin_read_image_file
  amastan_goblin_require_release_ref
  printf '%s\n' "$GOBLIN_RUNNER_IMAGE"
}

amastan_goblin_control_image_matches_config() {
  local got expected
  got=$(amastan_goblin_control_image) || return 1
  amastan_goblin_read_image_file
  expected="${GOBLIN_CONTROL_IMAGE}"
  [[ "$got" == "$expected" ]]
}