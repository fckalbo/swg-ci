#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
out=$("$REPO_ROOT/scripts/release/export-images.sh" --print 2>&1)

# Free images (Lite, Community) run config/packs/goblin-catalog-free.json: Firefox
# only. Brave and Google Chrome binaries must not be redistributed in them.
if ! printf '%s\n' "$out" | grep -q 'neko/firefox@'; then
  printf 'test_export_images_goblin_catalog: missing browser firefox\n' >&2
  exit 1
fi
for id in brave chrome; do
  if printf '%s\n' "$out" | grep -qi "neko/[a-z-]*$id"; then
    printf 'test_export_images_goblin_catalog: %s must not be exported in a free image\n' "$id" >&2
    exit 1
  fi
done

if ! printf '%s\n' "$out" | grep -q 'ghcr.io/m1k1o/neko/'; then
  printf 'test_export_images_goblin_catalog: expected Neko (m1k1o) browser images\n' >&2
  exit 1
fi

if printf '%s\n' "$out" | grep -qi 'kasmweb'; then
  printf 'test_export_images_goblin_catalog: Kasm images must not appear (Neko only)\n' >&2
  exit 1
fi

if printf '%s\n' "$out" | grep -qi 'tor-browser\|/tor'; then
  printf 'test_export_images_goblin_catalog: tor must not be exported\n' >&2
  exit 1
fi

if ! printf '%s\n' "$out" | grep -q 'coturn/coturn:4.6.2@'; then
  printf 'test_export_images_goblin_catalog: missing TURN image (coturn 4.6.2)\n' >&2
  exit 1
fi

printf 'test_export_images_goblin_catalog: OK\n'