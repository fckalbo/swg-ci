#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
bad=0
while IFS= read -r -d '' f; do
  if grep -q 'AMASTAN_PRODUCT_IMAGE_TAG' "$f"; then
    printf 'test_sku_no_product_image_tag: %s must not set AMASTAN_PRODUCT_IMAGE_TAG\n' "$f" >&2
    bad=1
  fi
done < <(find "$REPO_ROOT/config/sku" -name '*.env' -print0)

if [[ $bad -ne 0 ]]; then
  exit 1
fi
printf 'test_sku_no_product_image_tag: OK\n'