#!/usr/bin/env bash
# The image carries the SSO images (Keycloak, its PostgreSQL, the init job) whatever the switch,
# and the two checks of stack start agree with that in both directions:
#   - SSO off: nothing complains about images that are loaded but not used by this start;
#   - SSO on (or off): an SSO image of the manifest that is not loaded is an error, by name.
# The real library (scripts/release/lib-verify-preloaded-images.sh) against a fake docker that
# answers `image inspect` from a list and `compose config` from a model file.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
LIB="$REPO_ROOT/scripts/release/lib-verify-preloaded-images.sh"
ME=test_preloaded_images_sso
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

W=$(mktemp -d "${TMPDIR:-/tmp}/preloaded-sso.XXXXXX")
trap 'rm -rf "$W"' EXIT
mkdir "$W/bin" "$W/root"

D=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
SIDECAR="amastan/sidecar:fixture0"
KEYCLOAK="quay.io/keycloak/keycloak:25.0@sha256:$D"
POSTGRES="postgres:16-alpine@sha256:$D"
PYTHON="python:3.12-alpine@sha256:$D"
MONGO="mongo:8@sha256:$D"

cat >"$W/bin/docker" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$W/calls.log"
if [[ "\$1 \$2" == "image inspect" ]]; then
  ref=\${@: -1}
  grep -qxF -- "\$ref" "$W/present" && exit 0
  echo "Error response from daemon: No such image: \$ref" >&2
  exit 1
fi
if [[ "\$1" == compose ]]; then
  cat "$W/model.json"
  exit 0
fi
exit 0
EOF
chmod +x "$W/bin/docker"

# The manifest of an image built by the release path: it lists the three SSO images.
python3 - "$W/manifest.json" "$SIDECAR" "$MONGO" "$KEYCLOAK" "$POSTGRES" "$PYTHON" <<'PY'
import json, sys
json.dump({"bundle_format": 2, "images": [{"image": ref, "bundle": f"b{i}.tar.zst"} for i, ref in enumerate(sys.argv[2:])]}, open(sys.argv[1], "w"))
PY

model() { # model off|on: what `compose config` gives stack start with the switch off / on
  local sso=""
  [[ $1 == on ]] && sso=",\"keycloak\":{\"image\":\"$KEYCLOAK\"},\"keycloak-db\":{\"image\":\"$POSTGRES\"},\"keycloak-init\":{\"image\":\"$PYTHON\"}"
  printf '{"services":{"sidecar-a":{"image":"%s"},"mongo-rs-0":{"image":"%s"}%s}}' "$SIDECAR" "$MONGO" "$sso" >"$W/model.json"
}
present() { printf '%s\n' "$@" >"$W/present"; }
checks() { # both checks of stack start, as amastan-stack-up runs them; output in $OUT, status returned
  local rc=0
  OUT=$(
    PATH="$W/bin:$PATH" bash -c '
      set -euo pipefail
      source "$1"
      amastan_verify_docker_images_present "$2" || { echo "MANIFEST_CHECK_FAILED"; exit 1; }
      amastan_verify_compose_product_images_present "docker compose -p amastan-community" "$3" || { echo "PRODUCT_CHECK_FAILED rc=$?"; exit 1; }
    ' _ "$LIB" "$W/manifest.json" "$W/root" 2>&1
  ) || rc=$?
  return $rc
}

# 1. Everything the image carries is loaded. SSO off: the three are loaded and unused; nothing
#    complains, and nothing names them. SSO on: the same answer.
present "$SIDECAR" "$MONGO" "$KEYCLOAK" "$POSTGRES" "$PYTHON"
for sso in off on; do
  model "$sso"
  checks || die "SSO $sso, everything loaded: a check failed: $OUT"
  [[ -z $OUT ]] || die "SSO $sso, everything loaded: the checks said something: $OUT"
done

# 2. An SSO image of the manifest is not loaded: an error that names it, with SSO on (this start
#    needs it) and with SSO off (the appliance can be switched on later, without a registry).
for missing in "$KEYCLOAK" "$POSTGRES" "$PYTHON"; do
  keep=()
  for ref in "$SIDECAR" "$MONGO" "$KEYCLOAK" "$POSTGRES" "$PYTHON"; do [[ $ref == "$missing" ]] || keep+=("$ref"); done
  present "${keep[@]}"
  for sso in on off; do
    model "$sso"
    if checks; then die "SSO $sso: ${missing%%@*} is not loaded and no check failed"; fi
    [[ $OUT == *"missing docker image: $missing"* && $OUT == *MANIFEST_CHECK_FAILED* ]] ||
      die "SSO $sso: the missing ${missing%%@*} is not named by the manifest check: $OUT"
  done
done

# 3. The product-image check itself looks at the product tags of this start only: with the SSO
#    services in the model it does not ask for more than the manifest check does, and a missing
#    product tag is named whatever the switch.
present "$MONGO" "$KEYCLOAK" "$POSTGRES" "$PYTHON"
printf '{"bundle_format": 2, "images": []}' >"$W/manifest.json"
for sso in off on; do
  model "$sso"
  if checks; then die "SSO $sso: the product image is not loaded and no check failed"; fi
  [[ $OUT == *"missing local product image: sidecar-a"*"$SIDECAR"* && $OUT == *"PRODUCT_CHECK_FAILED rc=1"* ]] ||
    die "SSO $sso: the missing product image is not named: $OUT"
  [[ $OUT != *keycloak* && $OUT != *postgres* ]] || die "SSO $sso: the product check complains about an SSO image: $OUT"
done

# 4. A render that fails is not "nothing to check" (exit status 2, compose's message shown).
cat >"$W/bin/docker" <<EOF
#!/usr/bin/env bash
if [[ "\$1" == compose ]]; then echo "env file $W/root/secrets/sidecar.env not found" >&2; exit 14; fi
exit 0
EOF
if checks; then die "a failed render passed the product-image check"; fi
[[ $OUT == *"docker compose config failed (exit 14)"* && $OUT == *"secrets/sidecar.env not found"* && $OUT == *"PRODUCT_CHECK_FAILED rc=2"* ]] ||
  die "a failed render is not reported with its message and status 2: $OUT"

printf '%s: OK\n' "$ME"
