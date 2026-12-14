#!/bin/sh
set -eu
cp /etc/redis/sentinel.conf /tmp/sentinel.conf
if [ -n "${REDIS_PASSWORD:-}" ]; then
  printf 'sentinel auth-pass mymaster %s\n' "$REDIS_PASSWORD" >>/tmp/sentinel.conf
fi
exec redis-sentinel /tmp/sentinel.conf
