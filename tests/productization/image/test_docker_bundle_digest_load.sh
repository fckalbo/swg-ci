#!/usr/bin/env bash
# Regression: digest-pinned compose refs survive export docker save → load (containerd store).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/release/lib-docker-image-bundle.sh
source "$REPO_ROOT/scripts/release/lib-docker-image-bundle.sh"

die() { printf 'test_docker_bundle_digest_load: %s\n' "$*" >&2; exit 1; }

if ! command -v docker >/dev/null 2>&1; then
  if [[ ${AMASTAN_REQUIRE_LIVE:-} == 1 ]]; then
    printf 'test_docker_bundle_digest_load: FAIL: AMASTAN_REQUIRE_LIVE=1 but docker is missing\n' >&2
    exit 1
  fi
  printf 'test_docker_bundle_digest_load: SKIP (docker not installed)\n'
  exit 0
fi

cleanup() {
  [[ -n ${DIND_CID:-} ]] && docker rm -f "$DIND_CID" >/dev/null 2>&1 || true
  unset DOCKER_HOST DOCKER_TLS_VERIFY DOCKER_CERT_PATH 2>/dev/null || true
}
trap cleanup EXIT

dind_start() {
  DIND_CID="amastan-digest-load-$$"
  docker rm -f "$DIND_CID" >/dev/null 2>&1 || true
  docker run -d --privileged --name "$DIND_CID" \
    -p 127.0.0.1:2375:2375 \
    -e DOCKER_TLS_CERTDIR= \
    docker:29-dind \
    dockerd -H tcp://0.0.0.0:2375 --host=unix:///var/run/docker.sock \
    >/dev/null
  export DOCKER_HOST="tcp://127.0.0.1:2375"
  unset DOCKER_TLS_VERIFY DOCKER_CERT_PATH
  for _ in $(seq 1 60); do
    docker info >/dev/null 2>&1 && return 0
    sleep 1
  done
  die "dind did not become ready"
}

ensure_containerd_store() {
  if amastan_docker_using_containerd_store; then
    return 0
  fi
  if [[ ${AMASTAN_DIGEST_LOAD_USE_DIND:-1} == 0 ]]; then
    die "host docker is not on containerd image store ($(amastan_docker_image_store_type)); set AMASTAN_DIGEST_LOAD_USE_DIND=1"
  fi
  if ! docker info >/dev/null 2>&1; then
    die "docker not reachable"
  fi
  dind_start
  amastan_docker_using_containerd_store || die "dind docker missing containerd image store"
}

# Pinned refs from Community export (small + one product-style tag).
REDIS='redis:8-alpine@sha256:7958cfbb9d152f87dadfbc89f1b0b15938f0b81ff8982feb327476f4911935c3'
ALERT='prom/alertmanager:v0.27.0@sha256:e13b6ed5cb929eeaee733479dce55e10eb3bc2e9c4586c705a4e8da41e5eacf5'

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"; cleanup' EXIT

ensure_containerd_store

pull_save_load_check() {
  local ref=$1 bundle=$2
  printf '==> pull %s\n' "$ref"
  docker pull "$ref" >/dev/null
  local out="$WORKDIR/$bundle"
  amastan_export_docker_save_image "$ref" "$out" || die "save failed: $ref"
  local id
  id=$(docker image inspect -f '{{.Id}}' "$ref")
  docker rmi -f "$ref" "$(amastan_docker_save_tag_ref "$ref")" >/dev/null 2>&1 || true
  docker load -i "$out" >/dev/null
  if ! docker image inspect "$ref" >/dev/null 2>&1; then
    docker pull "$ref" >/dev/null 2>&1 || true
  fi
  docker image inspect "$ref" >/dev/null 2>&1 || die "inspect by digest failed after load: $ref"
  [[ "$(docker image inspect -f '{{.Id}}' "$ref")" == "$id" ]] || die "image id drift: $ref"
}

pull_save_load_check "$REDIS" redis.tar
pull_save_load_check "$ALERT" alertmanager.tar

# Host tag collision: redis:8-alpine already points elsewhere — save must restore host tag.
printf '==> export save with conflicting host tag %s\n' "redis:8-alpine"
docker pull "$REDIS" >/dev/null
docker pull alpine:3.20 >/dev/null
HOST_TAG=$(amastan_docker_save_tag_ref "$REDIS")
docker tag alpine:3.20 "$HOST_TAG"
HOST_PRIOR=$(docker image inspect -f '{{.Id}}' "$HOST_TAG")
PINNED_ID=$(docker image inspect -f '{{.Id}}' "$REDIS")
[[ $HOST_PRIOR != "$PINNED_ID" ]] || die "test setup: need distinct host vs pinned image ids"
CONFlict_OUT="$WORKDIR/redis-conflict.tar"
amastan_export_docker_save_image "$REDIS" "$CONFlict_OUT" || die "save with host tag conflict failed"
RESTORED=$(docker image inspect -f '{{.Id}}' "$HOST_TAG")
[[ $RESTORED == "$HOST_PRIOR" ]] || die "host tag $HOST_TAG not restored (got $RESTORED want $HOST_PRIOR)"
docker rmi -f "$REDIS" "$HOST_TAG" >/dev/null 2>&1 || true
docker load -i "$CONFlict_OUT" >/dev/null
[[ "$(docker image inspect -f '{{.Id}}' "$REDIS")" == "$PINNED_ID" ]] || die "bundle id drift after host-tag conflict save"

# minimal compose create --pull never
cat >"$WORKDIR/compose.yml" <<EOF
services:
  redis:
    image: $REDIS
  alertmanager:
    image: $ALERT
EOF
docker compose -f "$WORKDIR/compose.yml" config >/dev/null
docker compose -f "$WORKDIR/compose.yml" create --pull never >/dev/null 2>&1 || \
  docker compose -f "$WORKDIR/compose.yml" create --pull=never >/dev/null

printf 'test_docker_bundle_digest_load: OK\n'