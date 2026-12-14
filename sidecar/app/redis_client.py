"""Async Redis client factory (direct URL or Sentinel)."""

from __future__ import annotations

import redis.asyncio as aioredis
from redis.asyncio.sentinel import Sentinel

from . import config


def _parse_sentinel_hosts(raw: str) -> list[tuple[str, int]]:
    """Parse ``host:port,host:port`` into Sentinel address tuples."""
    out: list[tuple[str, int]] = []
    for part in raw.split(","):
        piece = part.strip()
        if not piece:
            continue
        if ":" in piece:
            host, port_s = piece.rsplit(":", 1)
            out.append((host.strip(), int(port_s.strip())))
        else:
            out.append((piece, 26379))
    return out


def create_async_redis_client() -> aioredis.Redis:
    """Build the shared async Redis client (URL or Sentinel master).

    Returns:
        Connected async Redis client (``decode_responses=True``).

    Raises:
        ValueError: Sentinel hosts configured but empty after parse.
        Propagates connection errors from redis-py.
    """
    if config.REDIS_SENTINEL_HOSTS:
        hosts = _parse_sentinel_hosts(config.REDIS_SENTINEL_HOSTS)
        if not hosts:
            raise ValueError("REDIS_SENTINEL_HOSTS is set but no valid host:port entries were parsed")
        password = config.REDIS_PASSWORD or None
        sentinel = Sentinel(
            hosts,
            socket_timeout=5.0,
            socket_connect_timeout=5.0,
            decode_responses=True,
            password=password,
        )
        return sentinel.master_for(
            config.REDIS_SENTINEL_MASTER,
            redis_class=aioredis.Redis,
            decode_responses=True,
            password=password,
            socket_timeout=5.0,
            socket_connect_timeout=5.0,
            retry_on_timeout=True,
            max_connections=config.REDIS_MAX_CONNECTIONS,
        )
    # Prefer REDIS_PASSWORD as a separate kwarg when the URL has no userinfo —
    # embedding base64 secrets in REDIS_URL breaks on / and + (layout standard/lite).
    # protocol=2 (RESP2) avoids Redis 8 HELLO-before-AUTH failures with redis-py
    # when the password is supplied as a separate kwarg (standard/lite layouts).
    url = config.REDIS_URL
    kwargs: dict = {
        "decode_responses": True,
        "max_connections": config.REDIS_MAX_CONNECTIONS,
        "socket_timeout": 5.0,
        "socket_connect_timeout": 5.0,
        "retry_on_timeout": True,
        "protocol": 2,
    }
    if config.REDIS_PASSWORD:
        authority = url.split("://", 1)[-1].split("/", 1)[0]
        if "@" not in authority:
            kwargs["password"] = config.REDIS_PASSWORD
    return aioredis.from_url(url, **kwargs)
