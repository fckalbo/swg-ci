#!/usr/bin/env bash
# W2-N: build or reuse the derived Envoy image when Dockerfile.envoy / entrypoint inputs change.
set -euo pipefail

amastan_envoy_sources_sha() {
  local root="${1:?}"
  sha256sum "${root}/Dockerfile.envoy" "${root}/scripts/runtime/envoy-entrypoint.sh" 2>/dev/null \
    | sha256sum | awk '{print $1}'
}

amastan_envoy_image_label() {
  local image="${1:?}"
  docker image inspect -f '{{index .Config.Labels "amastan.envoy.sources_sha256"}}' "$image" 2>/dev/null || true
}

amastan_envoy_image_needs_rebuild() {
  local image="${1:?}" want="${2:?}"
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    return 0
  fi
  local have
  have="$(amastan_envoy_image_label "$image")"
  [[ -z $have || $have != "$want" ]]
}

amastan_ensure_envoy_images() {
  local root="${1:?}" project="${2:-swg-project}"
  shift 2
  local services=("$@")
  ((${#services[@]})) || services=(envoy-a)
  local want; want="$(amastan_envoy_sources_sha "$root")"
  local stamp_file="${root}/config/dynamic/envoy-image.stamp"
  local need=0 svc img
  for svc in "${services[@]}"; do
    img="${project}-${svc}"
    if amastan_envoy_image_needs_rebuild "$img" "$want"; then
      need=1
      break
    fi
  done
  mkdir -p "$(dirname "$stamp_file")"
  printf '%s\n' "$want" >"$stamp_file"
  if ((need)); then
    echo "==> Envoy image sources sha ${want}; building ${project}-envoy-a"
    docker build --build-arg "ENVOY_SOURCES_SHA=${want}" -f "${root}/Dockerfile.envoy" -t "${project}-envoy-a" "${root}"
    for svc in "${services[@]}"; do
      [[ $svc == envoy-a ]] && continue
      docker tag "${project}-envoy-a" "${project}-${svc}"
    done
  else
    echo "==> Envoy image label already ${want}; skip Envoy rebuild"
  fi
}