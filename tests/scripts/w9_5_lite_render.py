"""Render the two Lite argvs of one source tree, normalised (ruling W9-5 LITE-PIN).

Usage: ``python -I w9_5_lite_render.py <tree> <out.json>``. ``<tree>`` is a checkout or an exported
commit; its own ``scripts/goblin/compose_config_test.py`` builds the argvs and runs ``docker compose
config`` in a temporary project, so the base and the branch are each rendered by their own tree with
the compose binary of this run. The output is ``{"lite": text, "lab-lite": text}``: sorted, indented
JSON with the tree, the temporary project, the Goblin fixture directory and the fixture's fresh
``GOBLIN_*TOKEN|KEY|SECRET`` values replaced by placeholders, so two trees compare line by line.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

PLANES = {"SWG_MGMT_IP": "192.0.2.10", "SWG_DATA_IP": "192.0.2.11"}
_VOLATILE_KEY = re.compile(r"^GOBLIN_[A-Z_]*(TOKEN|KEY|SECRET)$")
_TEMP_PROJECT = re.compile(r'[^"]*/compose-project-[^/"]+/[^/"]+')


def canonical(merged: dict, env: dict[str, str], tree: Path) -> str:
    text = json.dumps(merged, sort_keys=True, indent=1)
    text = _TEMP_PROJECT.sub("<PROJECT>", text).replace(str(tree), "<PROJECT>")
    text = text.replace(str(Path(env["GOBLIN_ENV_FILE"]).parent), "<FIXTURE>")
    for key in sorted(env):
        if _VOLATILE_KEY.match(key) and len(env[key]) >= 8:
            text = text.replace(json.dumps(env[key])[1:-1], f"<{key}>")
    return text + "\n"


def main(tree: Path, out: Path) -> None:
    sys.path.insert(0, str(tree / "scripts/goblin"))
    import compose_config_test as cct  # the tree's own builder

    assert Path(cct.__file__).resolve().is_relative_to(tree), f"imported {cct.__file__}, not the tree's"
    env = cct.build_compose_test_env(fixture_dir=cct.render_goblin_fixture_dir())
    env.update(PLANES)
    for key in ("SWG_DEPLOY_MODULES", "AMASTAN_MODULES_FILE", "SWG_PACK", "SWG_LAYOUT"):
        env.pop(key, None)
    pack_env = {**env, **cct.pack_sku_mem_limits("lite")}
    lite = cct.run_compose_config_in_temp_project(
        cct.compose_argv_with_env_file(cct.appliance_pack_argv("lite", pack_env)), pack_env
    )
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        argv = cct.deploy_print_compose_argv(layout="lite")
    finally:
        os.environ.clear()
        os.environ.update(saved)
    lab_lite = cct.run_compose_config_in_temp_project(argv, env)
    out.write_text(json.dumps({"lite": canonical(lite, pack_env, tree), "lab-lite": canonical(lab_lite, env, tree)}),
                   encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]))
