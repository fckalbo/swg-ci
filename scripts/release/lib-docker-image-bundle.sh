#!/usr/bin/env bash
# docker save/load helpers for digest-pinned compose exports (containerd image store).
set -euo pipefail

AMASTAN_DOCKER_SAVE_RESTORE_TAG=""
AMASTAN_DOCKER_SAVE_RESTORE_PRIOR_ID=""

amastan_docker_image_store_type() {
  docker info -f '{{index .DriverStatus 0 1}}' 2>/dev/null || true
}

amastan_docker_using_containerd_store() {
  [[ "$(amastan_docker_image_store_type)" == "io.containerd.snapshotter.v1" ]]
}

# Compose ref → tag half (never pass @sha256: to docker save — moby#46533).
amastan_docker_save_tag_ref() {
  local ref=${1:?}
  if [[ $ref == *@sha256:* ]]; then
    printf '%s' "${ref%%@sha256:*}"
  else
    printf '%s' "$ref"
  fi
}

amastan_docker_image_id() {
  local ref=${1:?}
  docker image inspect -f '{{.Id}}' "$ref"
}

amastan_docker_ids_match() {
  local a=${1:?} b=${2:?}
  [[ "$(amastan_docker_image_id "$a")" == "$(amastan_docker_image_id "$b")" ]]
}

amastan_export_tag_swap_restore() {
  [[ -n ${AMASTAN_DOCKER_SAVE_RESTORE_TAG:-} && -n ${AMASTAN_DOCKER_SAVE_RESTORE_PRIOR_ID:-} ]] || return 0
  printf 'lib-docker-image-bundle: restore host tag %s -> image id %s\n' \
    "$AMASTAN_DOCKER_SAVE_RESTORE_TAG" "$AMASTAN_DOCKER_SAVE_RESTORE_PRIOR_ID" >&2
  docker tag "$AMASTAN_DOCKER_SAVE_RESTORE_PRIOR_ID" "$AMASTAN_DOCKER_SAVE_RESTORE_TAG"
  unset AMASTAN_DOCKER_SAVE_RESTORE_TAG AMASTAN_DOCKER_SAVE_RESTORE_PRIOR_ID
}

# containerd store: ensure name:tag exists for docker save (no conflict with host tags).
amastan_docker_prepare_tag_for_digest_save() {
  local ref=${1:?} save_ref=${2:?}
  local digest_id prior_id
  if ! docker image inspect "$ref" >/dev/null 2>&1; then
    printf 'lib-docker-image-bundle: missing digest image: %s\n' "$ref" >&2
    return 1
  fi
  digest_id=$(amastan_docker_image_id "$ref")
  if docker image inspect "$save_ref" >/dev/null 2>&1; then
    prior_id=$(amastan_docker_image_id "$save_ref")
    if [[ $prior_id == "$digest_id" ]]; then
      return 0
    fi
    printf 'lib-docker-image-bundle: host tag %s is id %s; export needs digest id %s (temporary retag)\n' \
      "$save_ref" "$prior_id" "$digest_id" >&2
    AMASTAN_DOCKER_SAVE_RESTORE_TAG="$save_ref"
    AMASTAN_DOCKER_SAVE_RESTORE_PRIOR_ID="$prior_id"
    docker tag "$ref" "$save_ref"
    if ! amastan_docker_ids_match "$ref" "$save_ref"; then
      docker tag "$prior_id" "$save_ref"
      unset AMASTAN_DOCKER_SAVE_RESTORE_TAG AMASTAN_DOCKER_SAVE_RESTORE_PRIOR_ID
      printf 'lib-docker-image-bundle: retag %s -> %s did not match digest id\n' "$ref" "$save_ref" >&2
      return 1
    fi
    return 0
  fi
  docker tag "$ref" "$save_ref"
  if ! amastan_docker_ids_match "$ref" "$save_ref"; then
    printf 'lib-docker-image-bundle: docker tag %s -> %s changed image id\n' "$ref" "$save_ref" >&2
    return 1
  fi
}

# Export one image tarball. Digest refs: save tag half after ID check.
amastan_export_docker_save_image() {
  local ref=${1:?} out_tar=${2:?}
  local save_ref
  save_ref=$(amastan_docker_save_tag_ref "$ref")
  if ! docker image inspect "$ref" >/dev/null 2>&1; then
    printf 'lib-docker-image-bundle: missing image: %s\n' "$ref" >&2
    return 1
  fi
  if [[ $ref == *@sha256:* ]]; then
    amastan_docker_prepare_tag_for_digest_save "$ref" "$save_ref" || return 1
    if ! amastan_docker_ids_match "$ref" "$save_ref"; then
      printf 'lib-docker-image-bundle: tag %s does not match digest ref %s\n' "$save_ref" "$ref" >&2
      return 1
    fi
    if [[ -n ${AMASTAN_DOCKER_SAVE_RESTORE_TAG:-} ]]; then
      trap 'amastan_export_tag_swap_restore' RETURN
      trap 'amastan_export_tag_swap_restore' EXIT
    fi
  fi
  if ! amastan_docker_using_containerd_store; then
    printf 'lib-docker-image-bundle: WARN: export host not on containerd image store (%s); digest offline refs may break\n' \
      "$(amastan_docker_image_store_type)" >&2
  fi
  docker save -o "$out_tar" "$save_ref"
}

# Inspect ref, or tag half with matching manifest digest / image_id (post load).
amastan_docker_image_inspect_ok() {
  local ref=${1:?} image_id=${2:-} expect_digest=${3:-}
  if docker image inspect "$ref" >/dev/null 2>&1; then
    return 0
  fi
  [[ $ref == *@sha256:* ]] || return 1
  local tag="${ref%%@sha256:*}"
  [[ -n $expect_digest ]] || expect_digest="${ref#*@}"
  if ! docker image inspect "$tag" >/dev/null 2>&1; then
    return 1
  fi
  if [[ -n $image_id ]]; then
    local got
    got=$(docker image inspect -f '{{.Id}}' "$tag")
    [[ $got == "$image_id" ]] || return 1
  fi
  if [[ -n $expect_digest ]]; then
    docker image inspect -f '{{json .RepoDigests}}' "$tag" 2>/dev/null | grep -qF "$expect_digest" && return 0
    return 1
  fi
  return 0
}