#!/bin/sh
# Start redis-server with requirepass (and optional AI Guard ACL / replica) from a
# tmpfs config file (W3-K F-188). Passwords come from the container environment and
# must never appear on argv.
set -eu
conf="${REDIS_REQUIREPASS_CONF:-/tmp/redis-amastan.conf}"
umask 077
{
  printf 'appendonly yes\n'
  if [ -n "${REDIS_PASSWORD:-}" ]; then
    printf 'requirepass %s\n' "$REDIS_PASSWORD"
  fi
  if [ -n "${REDIS_REPLICAOF:-}" ]; then
    # e.g. REDIS_REPLICAOF="redis-master 6379"
    printf 'replicaof %s\n' "$REDIS_REPLICAOF"
    if [ -n "${REDIS_PASSWORD:-}" ]; then
      printf 'masterauth %s\n' "$REDIS_PASSWORD"
    fi
  fi
  if [ -n "${AI_GUARD_REDIS_PASSWORD:-}" ]; then
    # Same ACL as the former compose command line (Community AI Guard).
    printf 'user aiguard on >%s ~ai:policy:version ~tenant:*:swg:source_by_ip:* +get +ping +hello +auth +client|setinfo +client|setname\n' \
      "$AI_GUARD_REDIS_PASSWORD"
  fi
} >"$conf"
if [ -n "${REDIS_PASSWORD:-}" ]; then
  export REDISCLI_AUTH="$REDIS_PASSWORD"
fi
exec redis-server "$conf"
