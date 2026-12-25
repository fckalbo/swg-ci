"""Render the two Lite argvs of one source tree as its live start runs them with the egress on (W9-5b R1).

Usage: ``python -I w9_5b_lite_egress_render.py <tree> <out.json>``. The same two argvs, environment
and normalisation as ``w9_5_lite_render.py`` (W9-5 LITE-PIN), with single sign-on on (so Keycloak,
an egress member on Lite, is in the render), each argv passed first through ``<tree>``'s own live
egress step (``amastan_mgmt_egress_argv`` in its lib-stack-prepare.sh, ``AMASTAN_MGMT_EGRESS=on``),
which appends what a Lite box with the host firewall gets. So the base and the branch are each
rendered by their own tree's builder and step, with the compose binary of this run. The output is
``{"lite": text, "lab-lite": text}``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path


def _lite_pin_renderer():
    spec = importlib.util.spec_from_file_location("w9_5_lite_render", Path(__file__).with_name("w9_5_lite_render.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def live_egress_argv(tree: Path, argv: list[str]) -> list[str]:
    env = {k: v for k, v in os.environ.items() if k != "AMASTAN_MGMT_EGRESS"}
    env["AMASTAN_MGMT_EGRESS"] = "on"
    lib = tree / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
    proc = subprocess.run(
        ["bash", "-c", 'set -euo pipefail; ROOT=$1; log() { echo "log: $*" >&2; }; die() { echo "die: $*" >&2; exit 1; }; '
         'source "$2"; amastan_mgmt_egress_argv "$3"', "bash", str(tree), str(lib), " ".join(argv)],
        cwd=tree, env=env, capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    if proc.returncode != 0:
        raise SystemExit(f"the egress step of {tree} failed: {proc.stderr[-1500:]}")
    return proc.stdout.split()


def main(tree: Path, out: Path) -> None:
    pin = _lite_pin_renderer()
    sys.path.insert(0, str(tree / "scripts/goblin"))
    import compose_config_test as cct  # the tree's own builder

    assert Path(cct.__file__).resolve().is_relative_to(tree), f"imported {cct.__file__}, not the tree's"
    env = cct.build_compose_test_env(fixture_dir=cct.render_goblin_fixture_dir())
    env.update(pin.PLANES)
    for key in ("SWG_DEPLOY_MODULES", "AMASTAN_MODULES_FILE", "SWG_PACK", "SWG_LAYOUT"):
        env.pop(key, None)
    env["SWG_SSO_ENABLED"] = "1"
    pack_env = {**env, **cct.pack_sku_mem_limits("lite")}
    lite_argv = cct.compose_argv_with_env_file(cct.appliance_pack_argv("lite", pack_env))
    assert " --profile sso " in f" {' '.join(lite_argv)} ", f"the Lite pack argv has no sso profile: {lite_argv}"
    lite = cct.run_compose_config_in_temp_project(live_egress_argv(tree, lite_argv), pack_env)
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        argv = cct.deploy_print_compose_argv(layout="lite")
    finally:
        os.environ.clear()
        os.environ.update(saved)
    lab_lite = cct.run_compose_config_in_temp_project(live_egress_argv(tree, [*argv, "--profile", "sso"]), env)
    out.write_text(
        json.dumps({"lite": pin.canonical(lite, pack_env, tree), "lab-lite": pin.canonical(lab_lite, env, tree)}),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]))
