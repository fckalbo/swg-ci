#!/bin/sh
# W3-P F-031: start Redis via the W3-K requirepass helper, appending maxmemory +
# volatile-lru without putting passwords on argv. A fake redis-server on PATH
# appends the cap to the conf the requirepass script wrote, then execs the real
# binary. Never deletes or rewrites requirepass / ACL lines.
set -eu

REAL_REDIS=$(command -v redis-server) || {
  echo "redis-server not on PATH" >&2
  exit 1
}
bindir=$(mktemp -d)
cleanup() { rm -rf "$bindir"; }
trap cleanup EXIT

maxmem=${REDIS_MAXMEMORY:-192mb}
policy=${REDIS_MAXMEMORY_POLICY:-volatile-lru}

cat >"$bindir/redis-server" <<EOF
#!/bin/sh
set -eu
conf=\${1:-}
if [ -n "\$conf" ] && [ -f "\$conf" ]; then
  printf 'maxmemory %s\n' "$maxmem" >>"\$conf"
  printf 'maxmemory-policy %s\n' "$policy" >>"\$conf"
fi
exec "$REAL_REDIS" "\$@"
EOF
chmod 0700 "$bindir/redis-server"
export PATH="$bindir:$PATH"
exec /bin/sh /redis-with-requirepass.sh
