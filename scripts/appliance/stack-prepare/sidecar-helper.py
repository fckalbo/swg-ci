#!/usr/bin/env python3
"""amastan-stack-up prepare helper. Runs INSIDE the sidecar-a container.

Fed on stdin by lib-stack-prepare.sh (``docker exec -i <sidecar-a> python3 - <mode> ...``),
so it uses the sidecar image's own Python, PyJWT and ``app`` package, and the
JWT private key mounted at /config/jwt. Only ``snapshot`` uses the network
(Redis and Mongo inside the compose network).

Modes (stdout carries the result; errors go to stderr as one line, exit 1):
  wasm DAYS       Print the Envoy Wasm plugin JSON: the sidecar policy snapshot
                  (EDGE_POLICY_DIR/wasm_plugin_config.json) compacted for YAML, with a
                  classify JWT valid DAYS days. The static Envoy bootstrap embeds it and
                  nothing refreshes it there, so it must outlive the 15 min runtime token.
                  Its ai_guard section is computed now from the current module state
                  (R47), not taken from the snapshot: the snapshot is rebuilt only every
                  EDGE_POLICY_SNAPSHOT_SECONDS, so right after Setup switches the module
                  it still carries the old state. If the AI catalogue cannot be used the
                  guard is left off with one "sidecar-helper: WARN:" line (R51). A guard that
                  is on carries drill_key (AI_DRILL_KEY, 64 hex) for the leak drill;                   this is
                  the only place it enters a Wasm config. Its appeal_bypass_host is this
                  sidecar's now as well (the host of APPEAL_BASE_URL): the snapshot may be
                  from before the appeal address changed, and the filter takes that host from
                  this static config only. Its appeal_tls_connect_ip is SWG_DATA_IP when that
                  address is a usable non-loopback IPv4 (never APPEAL_BYPASS_HOST).
  listeners       Write LISTENERS_YAML_PATH (Envoy LDS file) from the sidecar template
                  when it is missing. Envoy refuses to start without that path.
  token KIND DAYS Print a service JWT. KIND: metrics (Prometheus scrape, aud metrics) or
                  email (email-ingester -> /classify, aud classify).
  snapshot        Build the edge policy snapshot once, in this process (Redis and Mongo
                  on the compose network only). The sidecar's own loop builds it on
                  leadership and then every EDGE_POLICY_SNAPSHOT_SECONDS (600 on the
                  appliance); a first attempt lost to a Redis timeout would otherwise
                  leave nothing for the whole prepare wait.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def fail(msg: str) -> None:
    print(f"sidecar-helper: {msg}", file=sys.stderr)
    raise SystemExit(1)


def _appeal_tls_connect_ip(raw: str) -> str:
    """SWG_DATA_IP only when a usable non-loopback IPv4 (same rule as connect_policy)."""
    import ipaddress

    try:
        addr = ipaddress.ip_address((raw or "").strip())
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if not isinstance(addr, ipaddress.IPv4Address):
        return ""
    if addr.is_unspecified or addr.is_loopback:
        return ""
    return str(addr)


def _days(raw: str) -> int:
    try:
        days = int(raw)
    except ValueError:
        fail(f"days must be an integer, got {raw!r}")
    if days < 1:
        fail("days must be >= 1")
    return days


def _snapshot() -> dict:
    from app import config

    path = Path(config.EDGE_POLICY_DIR) / "wasm_plugin_config.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"policy snapshot not written yet: {path}")
    except (OSError, ValueError) as exc:
        fail(f"policy snapshot unreadable: {path}: {exc}")
    if not isinstance(payload, dict) or not str(payload.get("policy_bundle") or "").strip():
        fail(f"policy snapshot has no policy_bundle yet: {path}")
    return payload


AI_GUARD_OFF = {"enabled": False, "workers": 2, "apps": []}
_HEX = frozenset("0123456789abcdefABCDEF")


def _drill_key() -> str | None:
    """AI_DRILL_KEY when it is exactly 64 hex characters, else None. The key goes only into this static
    Wasm config (never the 60 s bundle refresh) and is never printed on stderr or logged."""
    from app import config

    key = getattr(config, "AI_DRILL_KEY", "") or ""
    return key if len(key) == 64 and set(key) <= _HEX else None


def _ai_guard_now() -> dict:
    """The plugin's ai_guard section for the module state now (Community pack + ai_guard on).

    Ordinary browsing must never depend on the AI catalogue (R51): on any error the guard is
    left off with one warning on stderr, as the sidecar's snapshot builder does, and the render
    goes on. stack-prepare copies ``sidecar-helper: WARN:`` lines into the stack-up log.

    With the guard on it also carries ``drill_key`` (Plan 5 Task 9 leak drill) when AI_DRILL_KEY
    is valid; a guard that is off has no tagged request to drill, so it gets no key."""
    try:
        from app.ai_pack.catalogue import guard_plugin_payload, load_catalogue
        from app.ai_pack.gate import ai_guard_available

        guard = guard_plugin_payload(load_catalogue(), enabled=ai_guard_available())
        key = _drill_key() if guard.get("enabled") is True else None
        if key is not None:
            guard["drill_key"] = key
        return guard
    except Exception as exc:  # noqa: BLE001  (any failure: guard off, never a failed render)
        print(
            f"sidecar-helper: WARN: ai_guard left off: the AI catalogue is unavailable "
            f"({type(exc).__name__}: {exc})",
            file=sys.stderr,
        )
        return dict(AI_GUARD_OFF, apps=[])


def mode_wasm(days: int) -> None:
    from app import config
    from app.jwt_tokens import issue_classify_service_token
    from app.wasm_yaml_compact import compact_wasm_payload_for_envoy_yaml

    payload = _snapshot()
    payload["ai_guard"] = _ai_guard_now()
    payload["appeal_bypass_host"] = config.APPEAL_BYPASS_HOST
    # W3-R1 r8: CONNECT :8443 hole from SWG_DATA_IP only (never APPEAL_BYPASS_HOST).
    # Inline the same rule as connect_policy.appeal_tls_connect_ip (do not import that
    # module here: tests load the sidecar as both ``app`` and ``sidecar.app``).
    payload["appeal_tls_connect_ip"] = _appeal_tls_connect_ip(config.SWG_DATA_IP)
    payload["classify_jwt"] = issue_classify_service_token(expires_seconds=days * 86400)
    print(json.dumps(compact_wasm_payload_for_envoy_yaml(payload), indent=2))


def mode_listeners() -> None:
    from app import config

    dest = (config.LISTENERS_YAML_PATH or "").strip()
    if not dest:
        fail("LISTENERS_YAML_PATH is unset in sidecar-a")
    path = Path(dest)
    if path.is_file() and path.stat().st_size > 0:
        print(f"kept {path}")
        return
    from app.admin_network import _render_listeners_yaml
    from app.edge_policy.listeners_yaml_io import write_text_locked

    write_text_locked(path, _render_listeners_yaml([]))
    print(f"wrote {path}")


def mode_token(kind: str, days: int) -> None:
    from app import config
    from app.jwt_tokens import issue_access_token, issue_metrics_scrape_token

    # Neither is a console token: a console JWT (aud admin) is bound to a console account and
    # these services have none. No console role either, like the filter's token ("service").
    ttl = days * 86400
    if kind == "metrics":
        token = issue_metrics_scrape_token(expires_seconds=ttl)
    elif kind == "email":
        token = issue_access_token(
            sub="email-ingester",
            tenant_id="global",
            roles=["service"],
            expires_seconds=ttl,
            audience=config.JWT_AUDIENCE_CLASSIFY,
        )
    else:
        fail(f"unknown token kind {kind!r}")
    print(token)


def mode_snapshot() -> None:
    import asyncio

    from app import database
    from app.workers.edge_policy_snapshot import run_edge_policy_snapshot_once

    async def build() -> dict:
        await database.init_redis()
        await database.init_mongo()
        return await run_edge_policy_snapshot_once("global")

    result = asyncio.run(build()) or {}
    print(json.dumps({k: result.get(k) for k in ("skipped", "reason", "version") if k in result}))


def main(argv: list[str]) -> None:
    if not argv:
        fail("usage: wasm DAYS | listeners | token KIND DAYS | snapshot")
    mode, rest = argv[0], argv[1:]
    try:
        if mode == "wasm" and len(rest) == 1:
            mode_wasm(_days(rest[0]))
        elif mode == "listeners" and not rest:
            mode_listeners()
        elif mode == "token" and len(rest) == 2:
            mode_token(rest[0], _days(rest[1]))
        elif mode == "snapshot" and not rest:
            mode_snapshot()
        else:
            fail(f"bad arguments: {' '.join(argv)}")
    except SystemExit:
        raise
    except Exception as exc:  # one line for the Setup screen, not a traceback
        fail(f"{mode}: {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main(sys.argv[1:])
