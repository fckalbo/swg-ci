#!/usr/bin/env python3
"""Insert or update PR17d trap-warn Lua filter in Envoy YAML (ForceCommand-safe)."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MARKER_BEGIN = "# BEGIN amastan-pr17d-trap-warn"
MARKER_END = "# END amastan-pr17d-trap-warn"


def _lua_filter_yaml(*, lua_source: str, indent: str) -> str:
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
    pattern = re.compile(
        r"\n[ \t]*- name: envoy\.filters\.http\.lua\n"
        r"(?:.*?BEGIN amastan-pr17d-trap-warn).*?"
        r"(?:END amastan-pr17d-trap-warn)\n",
        re.DOTALL,
    )
    return pattern.sub("\n", text)


def patch_text(text: str, *, lua_source: str) -> str:
    text = _strip_existing(text)
    # Prefer insert after PR15 block end, else after wasm filename before DFP.
    pr15_end = re.compile(
        r"(# END amastan-pr15-response-scan\n)",
    )
    m = pr15_end.search(text)
    if m:
        indent_m = re.search(r"^([ \t]*)- name: envoy\.filters\.http\.lua\n[ \t]*# BEGIN amastan-pr15", text, re.M)
        indent = indent_m.group(1) if indent_m else "                            "
        return text[: m.end()] + _lua_filter_yaml(lua_source=lua_source, indent=indent) + text[m.end() :]

    anchor = re.compile(
        r'(filename:\s*"/etc/envoy/my_wasm_filter\.wasm"\n)'
        r'((?:[ \t]*#[^\n]*\n)*)'
        r'([ \t]*)(- name: envoy\.filters\.http\.dynamic_forward_proxy\n)',
    )

    def repl(mm: re.Match[str]) -> str:
        indent = mm.group(3)
        return (
            mm.group(1)
            + _lua_filter_yaml(lua_source=lua_source, indent=indent)
            + mm.group(2)
            + mm.group(3)
            + mm.group(4)
        )

    new, n = anchor.subn(repl, text, count=0)
    if n == 0:
        raise SystemExit("FAIL: could not find insert anchor for PR17d Lua filter")
    return new


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lua-file", required=True)
    ap.add_argument("--enabled", choices=("true", "false"), required=True)
    ap.add_argument("--bearer", required=True)
    ap.add_argument("yamls", nargs="+")
    args = ap.parse_args()
    lua = Path(args.lua_file).read_text(encoding="utf-8")
    lua = lua.replace("__PR17D_ENABLED__", args.enabled).replace(
        "__PR17D_BEARER__", args.bearer.replace("\\", "\\\\").replace('"', '\\"')
    )
    for path_s in args.yamls:
        path = Path(path_s)
        raw = path.read_text(encoding="utf-8")
        patched = patch_text(raw, lua_source=lua)
        path.write_text(patched, encoding="utf-8")
        print(f"OK patched {path} pr17d_enabled={args.enabled}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
