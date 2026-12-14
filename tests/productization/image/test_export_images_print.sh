#!/usr/bin/env bash
# Offline smoke: export-images --print lists Community layout and compose argv.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/release/export-images.sh"

if [[ -f "$REPO_ROOT/.env" ]]; then
  printf 'test_export_images_print: remove repo .env before running\n' >&2
  exit 1
fi

if ! out=$("$SCRIPT" --print 2>&1); then
  ec=$?
  printf 'test_export_images_print: export-images --print exited %s\n' "$ec" >&2
  printf '%s\n' "$out" >&2
  exit 1
fi

if ! printf '%s\n' "$out" | grep -qE 'layout: lite pack=(community|lite) SWG_SKU='; then
  printf 'test_export_images_print: missing Community layout line\n' >&2
  printf '%s\n' "$out" >&2
  exit 1
fi

if ! printf '%s\n' "$out" | grep -q 'compose: docker compose -p amastan-community'; then
  printf 'test_export_images_print: missing compose argv\n' >&2
  printf '%s\n' "$out" >&2
  exit 1
fi

if printf '%s\n' "$out" | grep -q 'compose/archive' && \
  ! printf '%s\n' "$out" | grep -q 'compose/archive/docker-compose.ha-data.yml'; then
  printf 'test_export_images_print: unexpected compose/archive overlay\n' >&2
  exit 1
fi

if ! printf '%s\n' "$out" | grep -q 'compose/layout/lite.yml'; then
  printf 'test_export_images_print: lite overlay missing\n' >&2
  exit 1
fi

if ! printf '%s\n' "$out" | grep -q 'compose/community/appliance-services.yml'; then
  printf 'test_export_images_print: appliance-services overlay missing\n' >&2
  exit 1
fi
if ! printf '%s\n' "$out" | grep -qE 'amastan/(sidecar|admin-ui):'; then
  printf 'test_export_images_print: expected amastan product image tags in render\n' >&2
  exit 1
fi

[[ ! -f "$REPO_ROOT/.env" ]] || {
  printf 'test_export_images_print: export must not create repo .env\n' >&2
  exit 1
}

# A render that failed, or that could not run, is a FAIL: this test exists to prove the image
# list, and a check that cannot verify must not say OK (it used to print OK for both texts).
if printf '%s\n' "$out" | grep -qi 'docker compose config failed'; then
  printf 'test_export_images_print: FAIL: docker compose config failed, the image list was not rendered\n' >&2
  printf '%s\n' "$out" >&2
  exit 1
fi
if printf '%s\n' "$out" | grep -qi 'docker not installed'; then
  printf 'test_export_images_print: FAIL: docker is not installed, the image list cannot be verified\n' >&2
  exit 1
fi
# The list itself: one "service<TAB>image" row per service, the product images among them.
if ! printf '%s\n' "$out" | grep -qE $'^sidecar-a\tamastan/sidecar:'; then
  printf 'test_export_images_print: FAIL: no "sidecar-a<TAB>amastan/sidecar:<ref>" row in the image list\n' >&2
  printf '%s\n' "$out" >&2
  exit 1
fi
rows=$(printf '%s\n' "$out" | grep -c $'\t' || true)
if [[ $rows -lt 10 ]]; then
  printf 'test_export_images_print: FAIL: only %s image rows (a Community render has more than ten services)\n' "$rows" >&2
  printf '%s\n' "$out" >&2
  exit 1
fi
printf 'test_export_images_print: OK (%s image rows)\n' "$rows"