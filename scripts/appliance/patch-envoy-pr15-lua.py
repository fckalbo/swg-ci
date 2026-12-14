#!/usr/bin/env python3
"""Insert or update PR15 Lua response-scan filter in Envoy YAML (ForceCommand-safe).

Does not touch the huge Wasm configuration line. Idempotent.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MARKER_BEGIN = "# BEGIN amastan-pr15-response-scan"
MARKER_END = "# END amastan-pr15-response-scan"


def _lua_filter_yaml(*, lua_source: str, indent: str) -> str:
    # Escape for YAML literal block: keep as quoted inline via | block
    # Ensure no TAB issues; indent each lua line under inline_string
    lua_lines = lua_source.splitlines()
    body = "\n".join(f"{indent}              {line}" if line else f"{indent}              " for line in lua_lines)
    return (
        f"{indent}- name: envoy.filters.http.lua\n"
        f"{indent}  # {MARKER_BEGIN}\n"
        f"{indent}  typed_config:\n"
        f'{indent}    "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua\n'
        f"{indent}    default_source_code:\n"
        f"{indent}      inline_string: |\n"
        f"{body}\n"
        f"{indent}  # {MARKER_END}\n"
    )


def _strip_existing(text: str) -> str:
    # Remove prior PR15 lua filter block (by marker or name+pr15 comment)
    pattern = re.compile(
        r"\n[ \t]*- name: envoy\.filters\.http\.lua\n"
        r"(?:.*?BEGIN amastan-pr15-response-scan).*?"
        r"(?:END amastan-pr15-response-scan)\n",
        re.DOTALL,
    )
    return pattern.sub("\n", text)


def patch_text(text: str, *, lua_source: str) -> str:
    text = _strip_existing(text)
    # Insert after wasm filter's filename line (stable anchor), before DFP.
    # Allow optional comment lines between wasm filename and DFP list item.
    anchor = re.compile(
        r'(filename:\s*"/etc/envoy/my_wasm_filter\.wasm"\n)'
        r'((?:[ \t]*#[^\n]*\n)*)'
        r'([ \t]*)(- name: envoy\.filters\.http\.dynamic_forward_proxy\n)',
    )

    def repl(m: re.Match[str]) -> str:
        indent = m.group(3)
        return (
            m.group(1)
            + _lua_filter_yaml(lua_source=lua_source, indent=indent)
            + m.group(2)
            + m.group(3)
            + m.group(4)
        )

    new, n = anchor.subn(repl, text, count=0)
    if n == 0:
        raise SystemExit("FAIL: could not find wasm→DFP anchor to insert PR15 Lua filter")
    return new


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lua-file", required=True)
    ap.add_argument("--enabled", choices=("true", "false"), required=True)
    ap.add_argument("--bearer", required=True, help="classify JWT for /scan/file")
    ap.add_argument("--max-bytes", type=int, default=50 * 1024 * 1024)
    ap.add_argument("--block-mode", choices=("true", "false"), default="false")
    ap.add_argument("yamls", nargs="+", help="Envoy YAML paths to patch")
    args = ap.parse_args()

    lua = Path(args.lua_file).read_text(encoding="utf-8")
    lua = (
        lua.replace("__PR15_ENABLED__", args.enabled)
        .replace("__PR15_BEARER__", args.bearer.replace("\\", "\\\\").replace('"', '\\"'))
        .replace("__PR15_MAX_BYTES__", str(args.max_bytes))
        .replace("__PR15_BLOCK_MODE__", args.block_mode)
    )
    # Lua boolean tokens must be bare true/false
    if args.enabled == "true":
        lua = lua.replace("local FF_ENABLED = true", "local FF_ENABLED = true")
    # bearer is inside quotes in template already as "__PR15_BEARER__"

    for path_s in args.yamls:
        path = Path(path_s)
        raw = path.read_text(encoding="utf-8")
        patched = patch_text(raw, lua_source=lua)
        path.write_text(patched, encoding="utf-8")
        print(f"OK patched {path} enabled={args.enabled} block_mode={args.block_mode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
