#!/usr/bin/env bash
# Verify manifest bundles and that docker has every image ref (post load).
set -euo pipefail

# W9-SEC1 R2: the programs this library runs. amastan-stack-up sets both (readonly) to its fixed
# absolute paths before it sources the library; a build host keeps python3 and docker from PATH.
# Python is handed docker as VERIFY_DOCKER_BIN (a prefix assignment to the readonly name would fail).
: "${VERIFY_PYTHON:=python3}" "${VERIFY_DOCKER:=docker}"
# W9-SEC1 R3: lib-docker-image-bundle.sh (export helpers, docker by name) is not loaded: nothing here
# calls it; export-images.sh sources it itself.

amastan_verify_manifest_bundle_files() {
  local manifest=$1 images_dir=$2
  if [[ ! -f $manifest ]]; then
    printf 'lib-verify-preloaded-images: missing preload manifest (shipped on the image): %s\n' "$manifest" >&2
    return 1
  fi
  MANIFEST_PATH="$manifest" IMAGES_DIR="$images_dir" VERIFY_DOCKER_BIN="$VERIFY_DOCKER" "$VERIFY_PYTHON" - <<'PY' || return 1
import glob
import json
import os
import sys

manifest = os.environ["MANIFEST_PATH"]
images_dir = os.environ["IMAGES_DIR"]
with open(manifest) as f:
    doc = json.load(f)
bundles = {os.path.basename(p) for p in glob.glob(os.path.join(images_dir, "*.tar.zst"))}
missing = []
for row in doc.get("images") or []:
    bundle = row.get("bundle") or ""
    ref = row.get("image") or ""
    if bundle and bundle not in bundles:
        missing.append(f"{ref} (bundle {bundle})")
if missing:
    print("missing bundle files:", *missing[:10], file=sys.stderr)
    sys.exit(1)
PY
}

amastan_docker_restore_digest_refs_manifest() {
  local manifest=$1
  if [[ ! -f $manifest ]]; then
    printf 'lib-verify-preloaded-images: missing preload manifest (shipped on the image): %s\n' "$manifest" >&2
    return 1
  fi
  MANIFEST_PATH="$manifest" VERIFY_DOCKER_BIN="$VERIFY_DOCKER" "$VERIFY_PYTHON" - <<'PY' || return 1
import json, os, subprocess, sys

manifest = os.environ["MANIFEST_PATH"]
with open(manifest) as f:
    doc = json.load(f)
for row in doc.get("images") or []:
    ref = (row.get("image") or "").strip()
    if not ref or "@sha256:" not in ref:
        continue
    if subprocess.run([os.environ["VERIFY_DOCKER_BIN"], "image", "inspect", ref], capture_output=True).returncode == 0:
        continue
    # containerd image store: register digest alias from locally loaded tag/layers
    p = subprocess.run([os.environ["VERIFY_DOCKER_BIN"], "pull", ref], capture_output=True, text=True)
    if p.returncode != 0:
        tag = ref.split("@sha256:")[0]
        iid = (row.get("image_id") or "").strip()
        r = subprocess.run(
            [os.environ["VERIFY_DOCKER_BIN"], "image", "inspect", "-f", "{{.Id}}", tag],
            capture_output=True,
            text=True,
        )
        msg = p.stderr or p.stdout or "docker pull failed"
        if r.returncode == 0 and iid and r.stdout.strip() == iid:
            print(
                f"digest ref not indexed after load (tag content OK): {ref}\n{msg}",
                file=sys.stderr,
            )
        else:
            print(f"failed to restore digest ref after load: {ref}\n{msg}", file=sys.stderr)
        sys.exit(1)
PY
}

# Image build only (03-preload): network OK — index digest refs after bundle load.
amastan_finalize_preloaded_docker_images() {
  local manifest=$1
  if [[ ! -f $manifest ]]; then
    printf 'lib-verify-preloaded-images: missing preload manifest (shipped on the image): %s\n' "$manifest" >&2
    return 1
  fi
  amastan_docker_restore_digest_refs_manifest "$manifest" || return 1
  amastan_verify_docker_images_present "$manifest"
}

# Runtime / stack-up: offline inspect only (no docker pull).
amastan_verify_docker_images_present() {
  local manifest=$1
  if [[ ! -f $manifest ]]; then
    printf 'lib-verify-preloaded-images: missing preload manifest (shipped on the image): %s\n' "$manifest" >&2
    return 1
  fi
  MANIFEST_PATH="$manifest" VERIFY_DOCKER_BIN="$VERIFY_DOCKER" "$VERIFY_PYTHON" - <<'PY' || return 1
import json, os, subprocess, sys

manifest = os.environ["MANIFEST_PATH"]
with open(manifest) as f:
    doc = json.load(f)
missing = []
for row in doc.get("images") or []:
    ref = (row.get("image") or "").strip()
    if not ref:
        continue
    iid = (row.get("image_id") or "").strip()
    digest = ""
    if "@sha256:" in ref:
        digest = ref.split("@sha256:", 1)[1]
        digest = f"sha256:{digest}" if not digest.startswith("sha256:") else digest
    if subprocess.run([os.environ["VERIFY_DOCKER_BIN"], "image", "inspect", ref], capture_output=True).returncode == 0:
        continue
    tag = ref.split("@sha256:")[0] if "@sha256:" in ref else ref
    ok = subprocess.run([os.environ["VERIFY_DOCKER_BIN"], "image", "inspect", tag], capture_output=True).returncode == 0
    if ok and iid:
        got = subprocess.run(
            [os.environ["VERIFY_DOCKER_BIN"], "image", "inspect", "-f", "{{.Id}}", tag],
            capture_output=True,
            text=True,
        )
        ok = got.returncode == 0 and got.stdout.strip() == iid
    if ok and digest:
        rd = subprocess.run(
            [os.environ["VERIFY_DOCKER_BIN"], "image", "inspect", "-f", "{{json .RepoDigests}}", tag],
            capture_output=True,
            text=True,
        )
        ok = rd.returncode == 0 and digest in (rd.stdout or "")
    if not ok:
        missing.append(ref)
if missing:
    for ref in missing:
        print(f"missing docker image: {ref}", file=sys.stderr)
    sys.exit(1)
PY
}

# Extra refs from rendered compose (service -> image) not necessarily in export manifest extras.
# Returns 0 when every amastan/* and goblin-control|runner image of the render is loaded, 1 when
# one is missing (named on stderr), 2 when the compose files do not render: then nothing was
# checked, and that is an error with compose's own message, never "nothing to check" (it used
# to return 0 there, so a box without its secrets/*.env skipped the check without a word).
# The only "nothing to check" left is a caller without a compose command (empty first argument).
amastan_verify_compose_product_images_present() {
  local compose_cmd=$1 project_root=${2:-/opt/amastan}
  [[ -n $compose_cmd ]] || return 0
  local json errf rc=0
  errf=$(mktemp "${TMPDIR:-/tmp}/amastan-compose-config.XXXXXX") || return 2
  # shellcheck disable=SC2086
  json=$(cd "$project_root" && eval "$compose_cmd config --format json" 2>"$errf") || rc=$?
  if [[ $rc -ne 0 ]]; then
    {
      printf 'cannot check the product images: docker compose config failed (exit %s) in %s:\n' "$rc" "$project_root"
      tail -n 5 "$errf" | sed 's/^/  /'
    } >&2
    rm -f "$errf"
    return 2
  fi
  rm -f "$errf"
  JSON_COMPOSE_CONFIG="$json" VERIFY_DOCKER_BIN="$VERIFY_DOCKER" "$VERIFY_PYTHON" - <<'PY' || return 1
import json, os, re, subprocess, sys

doc = json.loads(os.environ["JSON_COMPOSE_CONFIG"])
missing = []
for name, svc in sorted((doc.get("services") or {}).items()):
    img = (svc.get("image") or "").strip()
    if not img:
        continue
    if not (img.startswith("amastan/") or re.match(r"goblin-(control|runner):", img)):
        continue
    r = subprocess.run([os.environ["VERIFY_DOCKER_BIN"], "image", "inspect", img], capture_output=True)
    if r.returncode != 0:
        missing.append(f"{name}\t{img}")
if missing:
    for line in missing:
        print(f"missing local product image: {line}", file=sys.stderr)
    sys.exit(1)
PY
}

# Deprecated name: stack-up used to call all compose images; product check is the release gate.
amastan_verify_compose_images_present() {
  amastan_verify_compose_product_images_present "$@"
}