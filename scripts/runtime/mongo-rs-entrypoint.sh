#!/bin/bash
# Copy replica-set keyFile with mode 0400 — host bind-mounts often arrive too permissive for mongod.
set -euo pipefail
KEY_SRC="${MONGO_KEYFILE_SRC:-/etc/mongo/keyfile-src}"
KEY_DST="${MONGO_KEYFILE_DST:-/etc/mongo/keyfile}"
if [[ -f "$KEY_SRC" ]]; then
  install -m 0400 -o mongodb -g mongodb "$KEY_SRC" "$KEY_DST" 2>/dev/null \
    || install -m 0400 "$KEY_SRC" "$KEY_DST"
fi
exec docker-entrypoint.sh "$@"
