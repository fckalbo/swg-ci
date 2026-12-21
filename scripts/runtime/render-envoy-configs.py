#!/usr/bin/env python3
"""Render Envoy runtime configs from tracked templates and a generated Wasm config."""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile

PLACEHOLDER = "__AMASTAN_WASM_PLUGIN_CONFIG__"
# F-001 proxy internal-destination guard (sidecar/app/proxy_dest_guard.py): the forward-proxy
# resolvers (inline), the :authority deny (first HTTP filter) and the resolved-address deny (right
# after the dynamic forward proxy filter), each a "# <placeholder>" comment line in the templates.
DNS_PLACEHOLDER = "__AMASTAN_PROXY_DNS_RESOLVERS__"
GUARD_AUTHORITY_PLACEHOLDER = "__AMASTAN_PROXY_DEST_GUARD__"
GUARD_RESOLVED_PLACEHOLDER = "__AMASTAN_PROXY_DEST_GUARD_RESOLVED__"
# W1-F connect-time egress guard: one "# <placeholder>" line in every dynamic forward proxy cluster becomes
# its upstream_bind_config with the SO_MARK socket option (proxy_dest_guard.egress_mark_yaml).
EGRESS_MARK_PLACEHOLDER = "__AMASTAN_PROXY_EGRESS_MARK__"
# Envoy admin read-only listener and its cluster (the real admin is a Unix socket).
ADMIN_LISTENER_PLACEHOLDER = "__AMASTAN_ENVOY_ADMIN_READONLY__"
ADMIN_CLUSTER_PLACEHOLDER = "__AMASTAN_ENVOY_ADMIN_READONLY_CLUSTER__"
GUARD_MODULE = Path("sidecar/app/proxy_dest_guard.py")
# F-084: the IP-literal CONNECT route to the TLS bump (templates that have the bump: envoy-standard).
# W3-R1 / pf15-B + pf18-B: a prior CONNECT route tunnels <SWG_DATA_IP>:8443 (appeal TLS) to the
# fixed HAProxy TLS listener on the docker network so (1) the IP→bump matcher cannot MITM it after
# Wasm clears x-amastan-bump and (2) Envoy never DFP-dials the data address (R15 hairpin).
CONNECT_IP_PLACEHOLDER = "__AMASTAN_CONNECT_IP_TO_BUMP__"
APPEAL_TLS_HAPROXY_CLUSTER = "appeal_tls_haproxy_cluster"
_RBAC_PER_ROUTE_TYPE = "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute"
CONNECT_IP_TO_BUMP_ROUTE = f"""- match:
    connect_matcher: {{}}
    headers:
      - name: ":authority"
        string_match:
          safe_regex:
            regex: '^[0-9]{{1,3}}(\\.[0-9]{{1,3}}){{3}}:[0-9]{{1,5}}$'
  route:
    cluster: tls_bump_cluster
    upgrade_configs:
      - upgrade_type: CONNECT
        connect_config: {{}}
  # Not a forward-proxy cluster (W1-A): the resolved-address deny has nothing to check here.
  typed_per_filter_config:
    amastan.proxy_dest_guard.resolved:
      "@type": {_RBAC_PER_ROUTE_TYPE}
"""


def _appeal_tls_connect_tunnel_route(appeal_ip: str) -> str:
    """CONNECT <data>:8443 → HAProxy TLS listener (never tls_bump / never DFP to authority).

    Empty appeal_ip → no route. Match stays on ``<data>:8443`` only; upstream is the docker
    service ``haproxy:8443`` (HA and Standard layouts share that name).
    """
    raw = (appeal_ip or "").strip()
    if not raw:
        return ""
    # Same authority shape as proxy_dest_guard._appeal_tls_authority_regex (RE2, no lookahead).
    escaped = raw.replace(".", r"\.")
    regex = f"^{escaped}\\.?:8443$"
    return f"""- match:
    connect_matcher: {{}}
    headers:
      - name: ":authority"
        string_match:
          safe_regex:
            regex: '{regex}'
  route:
    cluster: {APPEAL_TLS_HAPROXY_CLUSTER}
    upgrade_configs:
      - upgrade_type: CONNECT
        connect_config: {{}}
  # Fixed cluster (not DFP): resolved-address deny has nothing to check here.
  typed_per_filter_config:
    amastan.proxy_dest_guard.resolved:
      "@type": {_RBAC_PER_ROUTE_TYPE}
"""


# W5F-REV (B10): inspected leaves name http://<SWG_DATA_IP>/amastan/pki/<hex CA key id>.crl, an always-empty CRL
# the bump serves on its health listener. Two "# <placeholder>" lines in a template with the bump (the backend and
# appeal_host virtual hosts of http_listener); the path pattern is shared with the bump (Go) and the Wasm (Rust).
INSPECTION_CRL_PLACEHOLDER = "__AMASTAN_INSPECTION_CRL_ROUTE__"
INSPECTION_CRL_CLUSTER = "tls_bump_crl_cluster"
# No upper bound on the key id: Envoy 1.30 refuses a bounded repetition such as {16,128} at its default RE2
# program-size limit (376 > 100), and raising it needs a deprecated field. A longer id only reaches the bump's fixed
# cluster, which serves the current CA's exact id and 404s anything else.
INSPECTION_CRL_PATH_REGEX = r"^/amastan/pki/[0-9a-f]{16,}\.crl$"


def _inspection_crl_address(proxy_guard: dict | None) -> str:
    """The guard's data address (SWG_DATA_IP) as a LAN IPv4 literal, or empty: no route (fail closed)."""
    raw = str(proxy_guard.get("appeal_tls_connect_address") or "") if isinstance(proxy_guard, dict) else ""
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return ""
    if addr.is_unspecified or addr.is_loopback:
        return ""
    return str(addr)


def _inspection_crl_route(data_ip: str, ai_guard_on: bool) -> str:
    """GET/HEAD of the CRL path on ``<data_ip>`` or ``<data_ip>:80`` only (the Wasm exception accepts the same
    literals: no trailing dot, no other port spelling) → the bump's CRL, 1 s, no retries."""
    authority = "^" + data_ip.replace(".", r"\.") + "(:80)?$"
    ai_off = "".join(
        f'    amastan.ai_guard.{mode}:\n      "@type": {_EXT_PROC}.ExtProcPerRoute\n      disabled: true\n'
        for mode in ("open", "closed")
    ) if ai_guard_on else ""
    return f"""- match:
    safe_regex:
      regex: '{INSPECTION_CRL_PATH_REGEX}'
    headers:
      - name: ":authority"
        string_match:
          safe_regex:
            regex: '{authority}'
      - name: ":method"
        string_match:
          safe_regex:
            regex: '^(GET|HEAD)$'
      # The path match above drops the query string; :path keeps it, so "?x" and "?" are refused here
      # (the Wasm exception refuses any query).
      - name: ":path"
        string_match:
          safe_regex:
            regex: '{INSPECTION_CRL_PATH_REGEX}'
  route:
    cluster: {INSPECTION_CRL_CLUSTER}
    timeout: 1s
  # A fixed internal cluster, never the forward proxy: both guards off here, as on POST /appeal (the
  # :authority deny refuses the data address on any port). Wasm and the download scan stay on.
  typed_per_filter_config:
    amastan.proxy_dest_guard.authority:
      "@type": {_RBAC_PER_ROUTE_TYPE}
    amastan.proxy_dest_guard.resolved:
      "@type": {_RBAC_PER_ROUTE_TYPE}
{ai_off}"""


# Review P2-2: a guard error stops only Envoy. Each generated config becomes this refusal (with the
# reason); envoy-entrypoint.sh refuses it and logs the reason, the rest of the stack starts.
REFUSED_PLACEHOLDER = "__AMASTAN_PROXY_GUARD_REFUSED__"
DOCKER_DNS = "127.0.0.11"
# Download scanning (Envoy Lua -> sidecar /scan/file -> ClamAV): every template carries the hook
# (envoy-standard on both listeners; envoy-a, envoy-b and envoy.yaml on http_listener), right
# before the dynamic forward proxy. file_scan_enabled arms it per edition (BE-03).
LUA_SCAN_PLACEHOLDER = "__AMASTAN_LUA_FILE_SCAN__"
LUA_SCAN_SOURCE = Path("config/envoy/lua/pr15_response_scan.lua")
# F-028: Community default 16 MiB (was 50 MiB); pack table can raise for paid packs later.
DEFAULT_SCAN_MAX_BYTES = 16 * 1024 * 1024
# F-164: exemption host for the appeal-only virtual host (domains list).
APPEAL_HOST_PLACEHOLDER = "__AMASTAN_APPEAL_HOST__"
# F-025: circuit breaker thresholds substituted from CIRCUIT_BREAKERS_BY_PACK.
CIRCUIT_BREAKERS_PLACEHOLDER = "__AMASTAN_CIRCUIT_BREAKERS__"
# W6F LABA-05: the plain-words page for a site that cannot be reached, on every listener that forwards to
# a dynamic forward proxy cluster. One source with the sidecar's listeners.yaml.j2.
UNREACHABLE_REPLY_PLACEHOLDER = "__AMASTAN_UPSTREAM_UNREACHABLE_REPLY__"
UNREACHABLE_REPLY_SOURCE = Path("sidecar/app/templates/upstream_unreachable_reply.yaml")
# Envoy mem_limit default on lite (compose/layout/lite.yml); concurrent scans = mem/(2*cap).
DEFAULT_ENVOY_MEM_MIB = 512
CONFIGS = ("envoy.yaml", "envoy-a.yaml", "envoy-b.yaml", "envoy-standard.yaml")
# F-025 (Envoy): safe defaults until W3-P measures on the proof VM. HAProxy maxconn is W3-P.
CIRCUIT_BREAKERS_BY_PACK: dict[str, dict[str, int]] = {
    "lite": {"max_connections": 512, "max_pending_requests": 512, "max_requests": 512},
    "community_lite": {"max_connections": 512, "max_pending_requests": 512, "max_requests": 512},
    "community": {"max_connections": 1024, "max_pending_requests": 1024, "max_requests": 1024},
    "community_standard": {"max_connections": 1024, "max_pending_requests": 1024, "max_requests": 1024},
    "business": {"max_connections": 2048, "max_pending_requests": 2048, "max_requests": 2048},
    "company": {"max_connections": 4096, "max_pending_requests": 4096, "max_requests": 4096},
}
# F-028: per-pack download scan buffer cap (bytes).
SCAN_MAX_BYTES_BY_PACK: dict[str, int] = {
    "lite": DEFAULT_SCAN_MAX_BYTES,
    "community_lite": DEFAULT_SCAN_MAX_BYTES,
    "community": DEFAULT_SCAN_MAX_BYTES,
    "community_standard": DEFAULT_SCAN_MAX_BYTES,
    "business": 32 * 1024 * 1024,
    "company": 32 * 1024 * 1024,
}
# Templates that carry the AI guard (the Community data plane). The HA templates never do: the
# module is Community-only (sidecar/app/ai_pack/gate.py), so they render the guard's JSON key only.
AI_GUARD_TEMPLATES = ("envoy-standard.yaml",)
AI_PLACEHOLDERS = (
    "__AMASTAN_AI_GUARD_FILTERS__",
    "__AMASTAN_AI_GUARD_VHOST_OFF__",
    "__AMASTAN_AI_GUARD_ROUTES_HTTP__",
    "__AMASTAN_AI_GUARD_ROUTES_INSPECTED__",
    "__AMASTAN_AI_GUARD_CLUSTER__",
    "__AMASTAN_AI_GUARD_LISTENERS__",
)
JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


class RenderError(Exception):
    pass


class GuardRenderError(RenderError):
    """The proxy guard cannot be built (no resolver, refused resolver, unknown plane address).
    Exit code 3: waiting for the sidecar does not fix it, so stack-prepare stops at once."""


def load_plugin_config(path: Path) -> dict[str, object]:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RenderError(f"generated Wasm config is missing: {path}") from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RenderError(f"generated Wasm config cannot be read as JSON: {path}") from exc

    if not isinstance(config, dict):
        raise RenderError(f"generated Wasm config must be a JSON object: {path}")
    token = config.get("classify_jwt")
    if not isinstance(token, str) or not JWT_RE.fullmatch(token):
        raise RenderError(f"generated Wasm config has no valid classify_jwt: {path}")
    bundle = config.get("policy_bundle")
    if not isinstance(bundle, str) or not bundle.strip():
        raise RenderError(f"generated Wasm config has no policy_bundle: {path}")
    try:
        policy = json.loads(bundle)
    except json.JSONDecodeError as exc:
        raise RenderError(f"generated Wasm config policy_bundle is invalid JSON: {path}") from exc
    if not isinstance(policy, dict) or not any(
        policy.get(key) for key in ("suffix_b64", "allow_bloom_b64", "block_bloom_b64")
    ):
        raise RenderError(f"generated Wasm config policy_bundle is empty: {path}")
    return config


def write_private(path: Path, content: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(content)
        os.replace(temp_name, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise


def _normalize_pack(pack: str | None) -> str:
    return (pack or "").strip().lower().replace("-", "_")


def circuit_breaker_thresholds(pack: str | None = None) -> dict[str, int]:
    """F-025: breaker numbers for ``pack`` (safe lite defaults when unset/unknown)."""
    key = _normalize_pack(pack) if pack else ""
    if not key:
        key = _normalize_pack(os.getenv("SWG_PACK_TYPE") or os.getenv("SWG_SKU") or "")
    return dict(CIRCUIT_BREAKERS_BY_PACK.get(key) or CIRCUIT_BREAKERS_BY_PACK["lite"])


def scan_max_bytes_for_pack(pack: str | None, plugin_config: dict[str, object] | None = None) -> int:
    """F-028: pack scan cap; plugin_config may only lower it."""
    key = _normalize_pack(pack) if pack else _normalize_pack(
        os.getenv("SWG_PACK_TYPE") or os.getenv("SWG_SKU") or ""
    )
    pack_cap = SCAN_MAX_BYTES_BY_PACK.get(key, DEFAULT_SCAN_MAX_BYTES)
    plugin_config = plugin_config or {}
    try:
        requested = int(plugin_config.get("file_scan_max_bytes") or pack_cap)
    except (TypeError, ValueError):
        requested = pack_cap
    return max(1, min(requested, pack_cap))


def scan_max_inflight(pack: str | None = None, *, envoy_mem_mib: int | None = None,
                      max_bytes: int | None = None) -> int:
    """F-028: concurrent buffered scans ≈ Envoy memory / (2 × cap), at least 1."""
    mem = envoy_mem_mib
    if mem is None:
        raw = (os.getenv("SWG_ENVOY_MEM_LIMIT") or "").strip().lower()
        if raw.endswith("g"):
            try:
                mem = int(float(raw[:-1]) * 1024)
            except ValueError:
                mem = DEFAULT_ENVOY_MEM_MIB
        elif raw.endswith("m"):
            try:
                mem = int(float(raw[:-1]))
            except ValueError:
                mem = DEFAULT_ENVOY_MEM_MIB
        else:
            mem = DEFAULT_ENVOY_MEM_MIB
    cap = max_bytes if max_bytes is not None else scan_max_bytes_for_pack(pack, {})
    cap_mib = max(1, cap // (1024 * 1024))
    return max(1, int(mem) // (2 * cap_mib))


def circuit_breakers_yaml(pack: str | None = None, *, indent: int = 0) -> str:
    """YAML map body for one circuit_breakers.thresholds[0] priority DEFAULT block."""
    thr = circuit_breaker_thresholds(pack)
    pad = " " * indent
    return (
        f"{pad}thresholds:\n"
        f"{pad}  - priority: DEFAULT\n"
        f"{pad}    max_connections: {thr['max_connections']}\n"
        f"{pad}    max_pending_requests: {thr['max_pending_requests']}\n"
        f"{pad}    max_requests: {thr['max_requests']}\n"
    )


def render_lua_file_scan(root: Path, plugin_config: dict[str, object]) -> str:
    """The download-scan Lua with its settings filled in.

    ``file_scan_enabled`` comes from the sidecar (the edition has file scanning); the
    token is the same classify token the Wasm filter uses. Block or detect-only is
    decided per response by the sidecar's runtime mode, not baked in here.
    """
    try:
        lua = (root / LUA_SCAN_SOURCE).read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise RenderError(f"download-scan Lua is missing: {root / LUA_SCAN_SOURCE}") from exc
    token = str(plugin_config.get("classify_jwt") or "")
    if not JWT_RE.match(token):
        raise RenderError("generated Wasm config has no valid classify_jwt for the download scan")
    enabled = bool(plugin_config.get("file_scan_enabled"))
    max_bytes = scan_max_bytes_for_pack(None, plugin_config)
    inflight = scan_max_inflight(None, max_bytes=max_bytes)
    out = (
        lua.replace("__PR15_ENABLED__", "true" if enabled else "false")
        .replace("__PR15_BEARER__", token)
        .replace("__PR15_MAX_BYTES__", str(max_bytes))
        .replace("__PR15_MAX_INFLIGHT__", str(inflight))
    )
    if "__PR15_" in out:
        raise RenderError("download-scan Lua has an unrendered placeholder")
    return out


def unreachable_reply_yaml(root: Path) -> str:
    """The ``local_reply_config`` block (W6F LABA-05), from the stack root or beside this script."""
    path = root / UNREACHABLE_REPLY_SOURCE
    if not path.is_file():
        path = Path(__file__).resolve().parents[2] / UNREACHABLE_REPLY_SOURCE
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise RenderError(f"the 'site cannot be reached' page is missing: {path}") from exc


def _indent_block(template: str, placeholder: str, block: str, *, as_comment: bool = False) -> str:
    """Replace a placeholder that sits alone on a line, keeping indent.

    as_comment: the line is the YAML comment "# <placeholder>" (the AI guard markers, so the raw
    template stays valid YAML); an empty block removes the line.
    """
    marker = f"# {placeholder}" if as_comment else placeholder
    lines = []
    for line in template.splitlines(keepends=True):
        stripped = line.strip()
        if stripped == marker:
            pad = line[: len(line) - len(line.lstrip())]
            lines.extend(pad + l + "\n" if l else "\n" for l in block.splitlines())
        else:
            lines.append(line)
    return "".join(lines)


_EXT_PROC = "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3"


def _ai_filter(mode: str, failure_mode_allow: bool) -> str:
    return f"""- name: amastan.ai_guard.{mode}
  typed_config:
    "@type": {_EXT_PROC}.ExternalProcessor
    grpc_service:
      envoy_grpc:
        cluster_name: ai_guard_cluster
    failure_mode_allow: {"true" if failure_mode_allow else "false"}
    message_timeout: 1s
    stat_prefix: ai_guard_{mode}
    processing_mode:
      request_header_mode: SEND
      response_header_mode: SKIP
      request_body_mode: BUFFERED_PARTIAL
      response_body_mode: NONE
      request_trailer_mode: SKIP
      response_trailer_mode: SKIP
"""


_AI_VHOST_OFF = f"""typed_per_filter_config:
  amastan.ai_guard.open:
    "@type": {_EXT_PROC}.ExtProcPerRoute
    disabled: true
  amastan.ai_guard.closed:
    "@type": {_EXT_PROC}.ExtProcPerRoute
    disabled: true
"""

_AI_MATCH_HEADER = {
    "closed": "    - name: x-amastan-ai-fail\n      string_match:\n        exact: closed\n",
    "open": "    - name: x-amastan-ai-app\n      present_match: true\n",
}
# A body that declares a content-length of at most six digits (under 1 MB) is buffered
# whole, so the guard gets it in one message; larger or chunked bodies take the
# partial-buffer route. The split route must come first.
_AI_LENGTH_HEADER = (
    "    - name: content-length\n      string_match:\n        safe_regex:\n"
    "          regex: ^[0-9]{1,6}$\n"
)
_AI_SPLIT_OVERRIDES = """      overrides:
        processing_mode:
          request_header_mode: SEND
          response_header_mode: SKIP
          request_body_mode: BUFFERED
          response_body_mode: NONE
          request_trailer_mode: SKIP
          response_trailer_mode: SKIP
"""


# Leak drill (Plan 5 Task 9): only the Wasm filter can set x-amastan-drill (it strips every client
# x-amastan-* header) and it sets "ok" only on a verified marker. Such a request goes through the guard
# exactly like its twin, then to a sink inside Envoy on loopback instead of the site.
_AI_DRILL_HEADER = "    - name: x-amastan-drill\n      string_match:\n        exact: ok\n"
DRILL_SINK_CLUSTER = "ai_drill_sink_cluster"
DRILL_SINK_ADDRESS = "127.0.0.1"     # loopback inside the Envoy container, never a LAN address
DRILL_SINK_PORT = 10099


_RESOLVED_FILTER = "amastan.proxy_dest_guard.resolved"   # proxy_dest_guard.RESOLVED_FILTER
_RBAC_PER_ROUTE = "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute"


def _ai_route(mode: str, cluster: str, split: bool, drill: bool = False) -> str:
    route = (f"  route:\n    cluster: {DRILL_SINK_CLUSTER}\n    timeout: 5s\n" if drill
             else f"  route:\n    cluster: {cluster}\n    timeout: 0s\n")
    return (
        "- match:\n    prefix: /\n    headers:\n"
        + _AI_MATCH_HEADER[mode]
        + (_AI_LENGTH_HEADER if split else "")
        + (_AI_DRILL_HEADER if drill else "")
        + route
        + f"  typed_per_filter_config:\n    amastan.ai_guard.{mode}:\n"
        + f'      "@type": {_EXT_PROC}.ExtProcPerRoute\n'
        + (_AI_SPLIT_OVERRIDES if split else "      overrides: {}\n")
        # The drill sink is a static loopback cluster, not a forward proxy: nothing resolved, so the
        # resolved-address deny opts out (its matcher would warn per drill request).
        + (f'    {_RESOLVED_FILTER}:\n      "@type": {_RBAC_PER_ROUTE}\n' if drill else "")
    )


def _ai_routes(cluster: str) -> str:
    """closed-split, closed, open-split, open; each one just after its drill twin (the same match plus
    x-amastan-drill: ok, the same per-filter config, the sink as cluster)."""
    return "".join(
        _ai_route(mode, cluster, split, drill)
        for mode in ("closed", "open") for split in (True, False) for drill in (True, False)
    )


_HCM = "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager"
_ROUTER = "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"

_DRILL_SINK_LISTENER = f"""# Leak drill sink: what the guard lets through lands here, never on the site.
- name: ai_drill_sink
  address:
    socket_address:
      address: {DRILL_SINK_ADDRESS}
      port_value: {DRILL_SINK_PORT}
  filter_chains:
    - filters:
        - name: envoy.filters.network.http_connection_manager
          typed_config:
            "@type": {_HCM}
            stat_prefix: ai_drill_sink
            route_config:
              name: ai_drill_sink_route
              virtual_hosts:
                - name: drill_sink
                  domains: ["*"]
                  routes:
                    - match:
                        prefix: /
                      direct_response:
                        status: 200
                        body:
                          inline_string: "amastan-drill-sink"
            http_filters:
              - name: envoy.filters.http.router
                typed_config:
                  "@type": {_ROUTER}
"""

_DRILL_SINK_CLUSTER = f"""- name: {DRILL_SINK_CLUSTER}
  type: STATIC
  connect_timeout: 1s
  load_assignment:
    cluster_name: {DRILL_SINK_CLUSTER}
    endpoints:
      - lb_endpoints:
          - endpoint: {{ address: {{ socket_address: {{ address: {DRILL_SINK_ADDRESS}, port_value: {DRILL_SINK_PORT} }} }} }}
"""


def _ai_cluster(workers: int) -> str:
    endpoints = "".join(
        f"          - endpoint: {{ address: {{ pipe: {{ path: /run/ai-guard/guard-{i}.sock }} }} }}\n"
        for i in range(workers)
    )
    # healthy_panic_threshold 0: a guard worker that is down or NOT_SERVING (no policy) is never load-balanced to.
    # Envoy's default (50%) sends requests to every host once none is healthy (spike Q3, e2e check 32).
    return f"""- name: ai_guard_cluster
  type: STATIC
  connect_timeout: 1s
  common_lb_config:
    healthy_panic_threshold:
      value: 0
  typed_extension_protocol_options:
    envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
      "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
      explicit_http_config:
        http2_protocol_options: {{}}
  health_checks:
    - timeout: 1s
      interval: 2s
      no_traffic_interval: 2s
      unhealthy_threshold: 2
      healthy_threshold: 1
      grpc_health_check: {{}}
  load_assignment:
    cluster_name: ai_guard_cluster
    endpoints:
      - lb_endpoints:
{endpoints}"""


def ai_guard_blocks(plugin_config: dict[str, object]) -> dict[str, str]:
    """YAML blocks for the AI guard placeholders; every value is "" unless the guard is on.

    On means ``ai_guard.enabled`` is true and at least one app is listed. The tagged routes
    only match requests the Wasm filter marked (x-amastan-ai-app / x-amastan-ai-fail); on, each has
    a drill twin to the loopback sink (listener ai_drill_sink, cluster ai_drill_sink_cluster).
    """
    blocks = {name: "" for name in AI_PLACEHOLDERS}
    guard = plugin_config.get("ai_guard")
    if not isinstance(guard, dict) or guard.get("enabled") is not True or not guard.get("apps"):
        return blocks
    workers = guard.get("workers")
    if isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= 8:
        raise RenderError("ai_guard.workers must be an integer from 1 to 8")
    blocks["__AMASTAN_AI_GUARD_FILTERS__"] = _ai_filter("open", True) + _ai_filter("closed", False)
    blocks["__AMASTAN_AI_GUARD_VHOST_OFF__"] = _AI_VHOST_OFF
    blocks["__AMASTAN_AI_GUARD_ROUTES_HTTP__"] = _ai_routes("dynamic_forward_proxy_cluster")
    blocks["__AMASTAN_AI_GUARD_ROUTES_INSPECTED__"] = _ai_routes("dynamic_forward_proxy_https_cluster")
    blocks["__AMASTAN_AI_GUARD_CLUSTER__"] = _ai_cluster(workers) + _DRILL_SINK_CLUSTER
    blocks["__AMASTAN_AI_GUARD_LISTENERS__"] = _DRILL_SINK_LISTENER
    return blocks


ADMIN_SOCKET = "/tmp/envoy-admin.sock"
ADMIN_READONLY_PATHS = ("/ready", "/stats", "/stats/prometheus", "/clusters", "/listeners")


def _admin_route(path: str) -> str:
    # Exact path: Envoy's path match ignores the query string, so ?format=json still matches.
    return f"""                    - match:
                        path: {path}
                        headers:
                          - name: ":method"
                            string_match:
                              safe_regex:
                                regex: "^(GET|HEAD)$"
                      route:
                        cluster: envoy_admin_uds
                        timeout: 10s
"""


# F-001: Envoy admin is a Unix socket (the admin: block of each template). The forward proxy runs in
# the same container, so a TCP admin, even on 127.0.0.1, was reachable through it. This listener
# serves only the read-only paths the healthchecks, dashboard, AI-guard doctor and Prometheus use;
# anything else is 404 and no POST is routed. It binds all container interfaces like the old admin
# did (compose publishes 9901 on host loopback only).
ADMIN_READONLY_LISTENER = f"""# Envoy admin, read-only (F-001): GET/HEAD {" ".join(ADMIN_READONLY_PATHS)}; anything else 404.
- name: envoy_admin_readonly
  address:
    socket_address:
      address: 0.0.0.0
      port_value: 9901
  filter_chains:
    - filters:
        - name: envoy.filters.network.http_connection_manager
          typed_config:
            "@type": {_HCM}
            stat_prefix: envoy_admin_readonly
            route_config:
              name: envoy_admin_readonly
              virtual_hosts:
                - name: envoy_admin_readonly
                  domains: ["*"]
                  routes:
{"".join(_admin_route(p) for p in ADMIN_READONLY_PATHS)}                    - match:
                        prefix: /
                      direct_response:
                        status: 404
            http_filters:
              - name: envoy.filters.http.router
                typed_config:
                  "@type": {_ROUTER}
"""

ADMIN_READONLY_CLUSTER = f"""# The real Envoy admin (Unix socket in this container), behind envoy_admin_readonly only.
- name: envoy_admin_uds
  type: STATIC
  connect_timeout: 1s
  load_assignment:
    cluster_name: envoy_admin_uds
    endpoints:
      - lb_endpoints:
          - endpoint: {{ address: {{ pipe: {{ path: {ADMIN_SOCKET} }} }} }}
"""


def _load_guard_module(root: Path):
    """sidecar/app/proxy_dest_guard.py by path (stdlib only; shared with the sidecar)."""
    path = root / GUARD_MODULE
    if not path.is_file():
        path = Path(__file__).resolve().parents[2] / GUARD_MODULE
    spec = importlib.util.spec_from_file_location("amastan_proxy_dest_guard", path)
    if spec is None or spec.loader is None or not path.is_file():
        raise GuardRenderError(f"cannot load the proxy guard helper: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_proxy_guard(
    root: Path,
    *,
    resolv_conf: Path | None = None,
    environ=None,
    host_addresses=None,
    docker_gateway_addresses=None,
    docker_subnets=None,
) -> dict:
    """The guard for the stack at ``root`` (resolvers, appliance and host addresses), or GuardRenderError."""
    guard_mod = _load_guard_module(root)
    kwargs: dict = {"environ": environ, "host_addresses": host_addresses}
    if resolv_conf is not None:
        kwargs["resolv_conf"] = resolv_conf
    if docker_gateway_addresses is not None:
        kwargs["docker_gateway_addresses"] = docker_gateway_addresses
    if docker_subnets is not None:
        kwargs["docker_subnets"] = docker_subnets
    try:
        return guard_mod.build_guard(root, **kwargs)
    except guard_mod.ProxyDestGuardError as exc:
        raise GuardRenderError(str(exc)) from exc


def _apply_proxy_guard(root: Path, template: str, rendered: str, guard: dict) -> str:
    """Fill the guard and Envoy admin placeholders; a template that lost one is refused."""
    guard_mod = _load_guard_module(root)
    lines = [ln.strip() for ln in template.splitlines()]
    dfp_filters = template.count("- name: envoy.filters.http.dynamic_forward_proxy")
    counts = {p: lines.count(f"# {p}") for p in (GUARD_AUTHORITY_PLACEHOLDER, GUARD_RESOLVED_PLACEHOLDER)}
    if dfp_filters < 1 or any(n != dfp_filters for n in counts.values()):
        raise RenderError(
            f"every dynamic forward proxy filter ({dfp_filters}) needs one '# {GUARD_AUTHORITY_PLACEHOLDER}' and "
            f"one '# {GUARD_RESOLVED_PLACEHOLDER}' line (found {counts})"
        )
    # One per DNS cache: a cache without resolvers makes c-ares read the container's resolv.conf,
    # which is Docker's DNS again.
    caches = template.count("dns_cache_config:")
    if caches < 1 or template.count(DNS_PLACEHOLDER) != caches:
        raise RenderError(
            f"every dns_cache_config ({caches}) needs one {DNS_PLACEHOLDER} (found {template.count(DNS_PLACEHOLDER)})"
        )
    for p in (ADMIN_LISTENER_PLACEHOLDER, ADMIN_CLUSTER_PLACEHOLDER):
        if lines.count(f"# {p}") != 1:
            raise RenderError(f"the template needs exactly one '# {p}' line")
    dfp_clusters = sum(1 for ln in lines if ln == f"name: {guard_mod.DFP_CLUSTER_TYPE}")
    marks = lines.count(f"# {EGRESS_MARK_PLACEHOLDER}")
    if dfp_clusters < 1 or marks != dfp_clusters:
        raise RenderError(f"every dynamic forward proxy cluster ({dfp_clusters}) needs one '# {EGRESS_MARK_PLACEHOLDER}' "
                          f"line (found {marks}): the egress mark (F-001)")
    rendered = rendered.replace(DNS_PLACEHOLDER, guard_mod.resolvers_flow_yaml(guard))
    for placeholder, block in (
        (GUARD_AUTHORITY_PLACEHOLDER, guard_mod.authority_filter_yaml(guard)),
        (GUARD_RESOLVED_PLACEHOLDER, guard_mod.resolved_filter_yaml(guard)),
        (ADMIN_LISTENER_PLACEHOLDER, ADMIN_READONLY_LISTENER),
        (ADMIN_CLUSTER_PLACEHOLDER, ADMIN_READONLY_CLUSTER),
        (EGRESS_MARK_PLACEHOLDER, guard_mod.egress_mark_yaml()),
    ):
        rendered = _indent_block(rendered, placeholder, block, as_comment=True)
    leftover = [p for p in (DNS_PLACEHOLDER, GUARD_AUTHORITY_PLACEHOLDER, GUARD_RESOLVED_PLACEHOLDER,
                            ADMIN_LISTENER_PLACEHOLDER, ADMIN_CLUSTER_PLACEHOLDER, EGRESS_MARK_PLACEHOLDER) if p in rendered]
    if leftover:
        raise RenderError(f"unrendered proxy guard placeholder remains: {', '.join(leftover)}")
    if DOCKER_DNS in rendered:
        raise RenderError(f"the rendered config still names Docker's DNS ({DOCKER_DNS})")
    # A placeholder on a static cluster, or one that lost its line: the mark must sit on every DFP cluster only.
    problems = guard_mod.egress_mark_problems(rendered)
    if problems:
        raise RenderError("egress mark (F-001): " + "; ".join(problems))
    header: list[str] = []
    for marker in (
        guard_mod.intranet_allowlist_marker(guard),
        guard_mod.egress_nft_ipv4_marker(guard),
        guard_mod.egress_nft_appeal_tls_marker(guard),
    ):
        if marker:
            header.append(marker)
    if header:
        rendered = "\n".join(header) + "\n" + rendered.lstrip("\n")
    return rendered


def render_text(root: Path, template: str, plugin_config: dict[str, object], *, guard_template: bool = False,
                proxy_guard: dict | None = None) -> str:
    """Render one template: Wasm config placeholders, then the download-scan Lua, then the AI guard,
    then the proxy internal-destination guard and the Envoy admin read-only listener.

    guard_template: the template is one the AI guard lives in; an enabled guard then needs every AI
    placeholder in it (defence in depth: a template that lost one must not drop the guard silently).
    proxy_guard: resolvers and appliance addresses (sidecar/app/proxy_dest_guard.py); built from the
    environment and ``root/.env`` when not given.
    """
    if proxy_guard is None:
        proxy_guard = build_proxy_guard(root)
    if guard_template and any(ai_guard_blocks(plugin_config).values()):
        lines = {ln.strip() for ln in template.splitlines()}
        missing = [p for p in AI_PLACEHOLDERS if f"# {p}" not in lines]
        if missing:
            raise RenderError(f"ai_guard is enabled but the template lacks {', '.join(missing)}")
    compact = json.dumps(plugin_config, separators=(",", ":"), ensure_ascii=True)
    rendered = template.replace(PLACEHOLDER, compact)
    # F-164: appeal-only virtual host domains list (exemption host).
    if APPEAL_HOST_PLACEHOLDER in rendered:
        guard_mod = _load_guard_module(root)
        appeal_host = str(plugin_config.get("appeal_bypass_host") or "").strip()
        if not appeal_host:
            appeal_host = guard_mod.resolve_appeal_host(
                environ=os.environ,
                env_file=root / ".env",
            )
        if not appeal_host:
            appeal_host = str(proxy_guard.get("appeal_tls_connect_address") or "").strip()
        if not appeal_host:
            addrs = list(proxy_guard.get("appliance_addresses") or [])
            appeal_host = addrs[1] if len(addrs) > 1 else (addrs[0] if addrs else "")
        if not appeal_host:
            raise RenderError(
                f"{APPEAL_HOST_PLACEHOLDER} present but no appeal host "
                "(set appeal_bypass_host / APPEAL_BYPASS_HOST / SWG_DATA_IP)"
            )
        rendered = rendered.replace(APPEAL_HOST_PLACEHOLDER, appeal_host)
    # F-025: pack-sized circuit breakers (comment placeholder sits alone under circuit_breakers:).
    if CIRCUIT_BREAKERS_PLACEHOLDER in rendered or f"# {CIRCUIT_BREAKERS_PLACEHOLDER}" in rendered:
        rendered = _indent_block(
            rendered, CIRCUIT_BREAKERS_PLACEHOLDER, circuit_breakers_yaml(None).rstrip("\n"), as_comment=True
        )
        if CIRCUIT_BREAKERS_PLACEHOLDER in rendered:
            raise RenderError(f"{CIRCUIT_BREAKERS_PLACEHOLDER} must sit alone on its line as a '# …' comment")
    if UNREACHABLE_REPLY_PLACEHOLDER in rendered:
        rendered = _indent_block(
            rendered, UNREACHABLE_REPLY_PLACEHOLDER, unreachable_reply_yaml(root).rstrip("\n"), as_comment=True
        )
        if UNREACHABLE_REPLY_PLACEHOLDER in rendered:
            raise RenderError(f"{UNREACHABLE_REPLY_PLACEHOLDER} must sit alone on its line as a '# …' comment")
    if LUA_SCAN_PLACEHOLDER in rendered:
        rendered = _indent_block(rendered, LUA_SCAN_PLACEHOLDER, render_lua_file_scan(root, plugin_config))
        if LUA_SCAN_PLACEHOLDER in rendered:
            raise RenderError("download-scan Lua placeholder must sit alone on its line")
    if any(p in rendered for p in AI_PLACEHOLDERS):
        for placeholder, block in ai_guard_blocks(plugin_config).items():
            rendered = _indent_block(rendered, placeholder, block, as_comment=True)
            if placeholder in rendered:
                raise RenderError(f"{placeholder} must sit alone on its line as a '# {placeholder}' comment")
    rendered = _apply_connect_ip_route(template, rendered, plugin_config, proxy_guard)
    rendered = _apply_inspection_crl_route(template, rendered, plugin_config, proxy_guard)
    return _apply_proxy_guard(root, template, rendered, proxy_guard)


def _apply_connect_ip_route(
    template: str,
    rendered: str,
    plugin_config: dict[str, object],
    proxy_guard: dict | None = None,
) -> str:
    """F-084: with inspection on, an allowed IP-literal CONNECT is inspected (the bump route); a template that
    carries the bump must keep the placeholder, or an allow-listed IP would be tunnelled uninspected.

    W3-R1 / pf15-B / pf18-B: when ``appeal_tls_connect_address`` is set, emit a prior CONNECT
    route that tunnels that address on :8443 to ``appeal_tls_haproxy_cluster`` (HAProxy on the
    docker network — never DFP to the authority, never bump).
    """
    lines = [ln.strip() for ln in template.splitlines()]
    has_bump = "cluster: tls_bump_cluster" in template
    n = lines.count(f"# {CONNECT_IP_PLACEHOLDER}")
    if has_bump and n != 1:
        raise RenderError(f"a template with the TLS bump needs exactly one '# {CONNECT_IP_PLACEHOLDER}' line (found {n})")
    if not has_bump and n:
        raise RenderError(f"'# {CONNECT_IP_PLACEHOLDER}' in a template without the TLS bump")
    if plugin_config.get("tls_inspect") is True:
        appeal = ""
        if isinstance(proxy_guard, dict):
            appeal = str(proxy_guard.get("appeal_tls_connect_address") or "").strip()
        block = _appeal_tls_connect_tunnel_route(appeal) + CONNECT_IP_TO_BUMP_ROUTE
    else:
        block = ""
    rendered = _indent_block(rendered, CONNECT_IP_PLACEHOLDER, block, as_comment=True)
    if CONNECT_IP_PLACEHOLDER in rendered:
        raise RenderError(f"{CONNECT_IP_PLACEHOLDER} must sit alone on its line as a comment")
    return rendered


def _apply_inspection_crl_route(
    template: str,
    rendered: str,
    plugin_config: dict[str, object],
    proxy_guard: dict | None = None,
) -> str:
    """W5F-REV (B10): the CRL route in both http_listener virtual hosts of a template with the bump, when the
    data address is known; otherwise nothing. A bump template must keep both placeholder lines (the route
    would go missing silently); a template without the bump (the HA ones) must carry none."""
    lines = [ln.strip() for ln in template.splitlines()]
    has_bump = "cluster: tls_bump_cluster" in template
    n = lines.count(f"# {INSPECTION_CRL_PLACEHOLDER}")
    if has_bump and n != 2:
        raise RenderError(f"a template with the TLS bump needs exactly two '# {INSPECTION_CRL_PLACEHOLDER}' lines, "
                          f"one per http_listener virtual host (found {n})")
    if not has_bump and n:
        raise RenderError(f"'# {INSPECTION_CRL_PLACEHOLDER}' in a template without the TLS bump")
    data_ip = _inspection_crl_address(proxy_guard) if has_bump else ""
    block = ""
    if data_ip:
        ai_on = bool(ai_guard_blocks(plugin_config)["__AMASTAN_AI_GUARD_FILTERS__"])
        block = _inspection_crl_route(data_ip, ai_on)
    rendered = _indent_block(rendered, INSPECTION_CRL_PLACEHOLDER, block, as_comment=True)
    if INSPECTION_CRL_PLACEHOLDER in rendered:
        raise RenderError(f"{INSPECTION_CRL_PLACEHOLDER} must sit alone on its line as a comment")
    return rendered


def _for_template(plugin_config: dict[str, object], name: str) -> dict[str, object]:
    """The Wasm config a template gets. Only a template that carries the AI guard keeps ``ai_guard.drill_key``:
    the HA templates never route to the drill sink, so the key has no business in their rendered files."""
    guard = plugin_config.get("ai_guard")
    if name in AI_GUARD_TEMPLATES or not isinstance(guard, dict) or "drill_key" not in guard:
        return plugin_config
    return {**plugin_config, "ai_guard": {k: v for k, v in guard.items() if k != "drill_key"}}


def write_public(path: Path, content: str) -> None:
    """Atomic write, mode 0644 (proxy-dns.json: no secret; the sidecars read it)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(content)
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise


def render(
    root: Path,
    *,
    resolv_conf: Path | None = None,
    environ=None,
    host_addresses=None,
    docker_gateway_addresses=None,
    docker_subnets=None,
) -> list[Path]:
    """Render the four Envoy configs (returned) and config/dynamic/proxy-dns.json for the sidecars."""
    config_dir = root / "config"
    generated_dir = config_dir / "generated"
    source_path = generated_dir / "wasm_plugin_config.json"
    plugin_config = load_plugin_config(source_path)
    compact = json.dumps(plugin_config, separators=(",", ":"), ensure_ascii=True)
    # Before any Envoy config is written. A guard error leaves refusals, never an unguarded config and
    # never the previous guard's config (it may deny an old address); proxy-dns.json goes too, so no
    # sidecar renders listeners.yaml from an old guard.
    guard_mod = _load_guard_module(root)
    guard_mod.write_stack_epoch_file(root)
    docker_query = guard_mod._resolve_docker_subnets_input(docker_subnets)
    try:
        proxy_guard = build_proxy_guard(
            root,
            resolv_conf=resolv_conf,
            environ=environ,
            host_addresses=host_addresses,
            docker_gateway_addresses=docker_gateway_addresses,
            docker_subnets=docker_query,
        )
    except GuardRenderError as exc:
        write_refusals(root, str(exc))
        raise
    rendered_by_path: list[tuple[Path, str]] = []

    for name in CONFIGS:
        template_path = config_dir / f"{name}.tmpl"
        try:
            template = template_path.read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise RenderError(f"tracked Envoy template is missing: {template_path}") from exc
        # One per Wasm filter instance: envoy-standard has two (port 80 and the HTTPS
        # inspection listener). All are replaced; envoy-entrypoint.sh refuses leftovers.
        if template.count(PLACEHOLDER) < 1:
            raise RenderError(
                f"Envoy template must contain a Wasm config placeholder: {template_path}"
            )
        try:
            rendered = render_text(root, template, _for_template(plugin_config, name),
                                   guard_template=name in AI_GUARD_TEMPLATES, proxy_guard=proxy_guard)
        except RenderError as exc:
            raise type(exc)(f"{template_path}: {exc}") from exc
        if PLACEHOLDER in rendered:
            raise RenderError(f"unrendered Wasm config placeholder remains: {template_path}")
        rendered_by_path.append((generated_dir / name, rendered))

    outputs = []
    for output_path, rendered in rendered_by_path:
        write_private(output_path, rendered)
        outputs.append(output_path)
    # The sidecar renders listeners.yaml from this file (/etc/envoy/dynamic/proxy-dns.json), so the
    # static and dynamic configs share one resolver list and one set of deny rules.
    write_public(root / guard_mod.GUARD_FILE, guard_mod.guard_json(proxy_guard))
    guard_mod.write_docker_networks_snapshot_file(root, docker_query=docker_query)
    return outputs


def write_refusals(root: Path, reason: str) -> None:
    reason = " ".join(reason.split())
    text = (f"# {REFUSED_PLACEHOLDER}\n"
            "# Envoy (the data-plane proxy) does not start: the proxy destination guard (F-001) cannot be built.\n"
            f"# reason: {reason}\n"
            "# Fix the reason (.env or Setup), then restart the stack; the next start renders the real config.\n")
    for name in CONFIGS:
        write_private(root / "config/generated" / name, text)
    guard_file = root / "config/dynamic/proxy-dns.json"
    try:
        guard_file.unlink()
    except FileNotFoundError:
        pass


def check_proxy_guard(root: Path, **guard_kwargs) -> tuple[bool, str]:
    """Does config/dynamic/proxy-dns.json hold the guard this environment gives now?"""
    guard_mod = _load_guard_module(root)
    path = root / guard_mod.GUARD_FILE
    current = build_proxy_guard(root, **guard_kwargs)
    try:
        written = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False, f"{path} is missing"
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return False, f"{path} cannot be read: {exc}"
    # resolver_source only says where the list came from (environment, .env, resolv.conf).
    def _rules(guard: object) -> object:
        return {k: v for k, v in guard.items() if k != "resolver_source"} if isinstance(guard, dict) else guard

    if _rules(written) != _rules(current):
        return False, f"{path} differs from the current resolvers / appliance addresses"
    return True, f"{path} is current"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--check-proxy-guard", action="store_true",
                        help="exit 0 when config/dynamic/proxy-dns.json is current, 1 when not, 3 on a guard error")
    parser.add_argument("--guard-digest", action="store_true",
                        help="print the guard digest of config/dynamic/proxy-dns.json (exit 1 when missing or invalid)")
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        if args.guard_digest:
            guard_mod = _load_guard_module(root)
            try:
                print(guard_mod.guard_digest(guard_mod.load_guard_file(root / guard_mod.GUARD_FILE)))
            except guard_mod.ProxyDestGuardError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1
            return 0
        if args.check_proxy_guard:
            ok, why = check_proxy_guard(root)
            print(why)
            return 0 if ok else 1
        outputs = render(root)
    except GuardRenderError as exc:
        print(f"ERROR: proxy guard: {exc}", file=sys.stderr)
        return 3
    except RenderError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for path in outputs:
        print(f"Rendered {path.relative_to(root)}")
    print(f"Rendered {_load_guard_module(root).GUARD_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
