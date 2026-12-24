"""W9-5 (CTO Q7): the PagerDuty key volume in real renders (docs/design/w9-5-chat-channels.md §6).

``docker compose config`` only (never ``up``), in a temporary project directory: the repository's
``.env`` and ``secrets/`` are never written. Docker is required: a host without it fails.

* Community standard (the Community pack argv, lab ``standard``) and HA (lab ``ha``): sidecar-a
  writes the key into the ``alertmanager_pagerduty`` volume; Alertmanager mounts it read-only with
  the PagerDuty template; a one-shot init owns the volume (no network, capabilities dropped but
  CHOWN/FOWNER); no published port is added; no other sidecar or service gets the volume.
* Lite (the Lite pack argv and lab ``lite``) renders none of it.
* Lite identity (rulings W9-5 P3-FOLD, LITE-PIN): the rendered Lite compose (the Lite pack argv and
  lab ``lite``) is byte for byte the base's, both rendered in this run with the same compose binary
  (``w9_5_lite_render.py``: each tree's own builder, one normalisation). The base is the merge-base
  of HEAD with ``origin/<BASE_BRANCH>`` (``GITHUB_BASE_REF`` in a pull request), exported with
  ``git archive``; no base fails, it never skips. A difference names the changed lines; a mutation
  that adds a service and an environment line to Lite is shown to fail that way.
* After W9-1 (CTO ruling): with W9-1's overlay ``compose/overlays/mgmt-egress.yml`` (appended last by
  the live start paths after their host-firewall check) the mail engine's default route is the
  management egress bridge, with no egress state mount (W9-1: only the exporter reads it); without
  it the mail engine is off the bridge; the Lite pack with the overlay still has no mail engine.
* CTO Q13: the mail engine gets the box's own plane addresses (``SWG_MGMT_IP``, ``SWG_DATA_IP``) so its
  address check refuses them as destinations; Lite runs no mail engine.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

from compose_config_test import (  # noqa: E402
    appliance_pack_argv,
    build_compose_test_env,
    compose_argv_with_env_file,
    deploy_print_compose_argv,
    pack_sku_mem_limits,
    render_goblin_fixture_dir,
    run_compose_config_in_temp_project,
)

PLANES = {"SWG_MGMT_IP": "192.0.2.10", "SWG_DATA_IP": "192.0.2.11"}
VOLUME = "alertmanager_pagerduty"
INIT = "alertmanager-pagerduty-init"
SIDECAR_DIR = "/var/lib/swg/alertmanager-pagerduty"
AM_DIR = "/etc/alertmanager/pagerduty"
AM_TPL = "/etc/alertmanager/alertmanager.pagerduty.yml.tpl"


@pytest.fixture(scope="module")
def base_env() -> dict[str, str]:
    assert shutil.which("docker"), "docker is required for the W9-5 render tests"
    env = build_compose_test_env(fixture_dir=render_goblin_fixture_dir())
    env.update(PLANES)
    for key in ("SWG_DEPLOY_MODULES", "AMASTAN_MODULES_FILE", "SWG_PACK", "SWG_LAYOUT"):
        env.pop(key, None)
    return env


OVERLAY = "compose/overlays/mgmt-egress.yml"
EGRESS_NET = "mgmt-egress"


def _lab(layout: str, env: dict[str, str], tail: tuple[str, ...] = ()) -> dict[str, Any]:
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        argv = deploy_print_compose_argv(layout=layout)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return run_compose_config_in_temp_project([*argv, *tail], env)


def _pack(pack: str, env: dict[str, str], tail: tuple[str, ...] = ()) -> dict[str, Any]:
    e = dict(env)
    e.update(pack_sku_mem_limits(pack))
    return run_compose_config_in_temp_project([*compose_argv_with_env_file(appliance_pack_argv(pack, e)), *tail], e)


@pytest.fixture(scope="module")
def renders(base_env) -> dict[str, dict[str, Any]]:
    return {
        "community": _pack("community", base_env),
        "lab-standard": _lab("standard", base_env),
        "lab-ha": _lab("ha", base_env),
        "lite": _pack("lite", base_env),
        "lab-lite": _lab("lite", base_env),
    }


def _mounts(spec: dict[str, Any]) -> list[dict[str, Any]]:
    return [v for v in (spec or {}).get("volumes") or [] if isinstance(v, dict)]


def _users_of(merged: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for name, spec in (merged.get("services") or {}).items():
        hits = [m for m in _mounts(spec) if m.get("type") == "volume" and m.get("source") == VOLUME]
        if hits:
            out[name] = hits
    return out


@pytest.mark.parametrize("name", ["community", "lab-standard", "lab-ha"])
def test_community_standard_and_ha_wire_the_key_volume(renders, name: str) -> None:
    merged = renders[name]
    services = merged["services"]
    users = _users_of(merged)
    assert set(users) == {"sidecar-a", "alertmanager", INIT}, sorted(users)
    (sc,) = users["sidecar-a"]
    assert sc["target"] == SIDECAR_DIR and not sc.get("read_only")
    (am,) = users["alertmanager"]
    assert am["target"] == AM_DIR and am.get("read_only") is True
    tpl = [m for m in _mounts(services["alertmanager"]) if m.get("target") == AM_TPL]
    assert tpl and tpl[0].get("read_only") is True and tpl[0]["source"].endswith(
        "monitoring/alertmanager/alertmanager.pagerduty.yml.tpl")
    dep = (services["alertmanager"].get("depends_on") or {}).get(INIT) or {}
    assert dep.get("condition") == "service_completed_successfully"

    init = services[INIT]
    assert init.get("network_mode") == "none" and not init.get("ports")
    assert init.get("cap_drop") == ["ALL"] and sorted(init.get("cap_add") or []) == ["CHOWN", "FOWNER"]
    assert "no-new-privileges:true" in (init.get("security_opt") or [])
    assert init.get("restart") in ("no", None) and init.get("mem_limit")
    assert init["image"] == services["alertmanager"]["image"], "the init reuses the pinned Alertmanager image"
    assert VOLUME in (merged.get("volumes") or {})


@pytest.mark.parametrize("name", ["lite", "lab-lite"])
def test_lite_renders_none_of_it(renders, name: str) -> None:
    merged = renders[name]
    assert _users_of(merged) == {}
    assert INIT not in merged["services"]
    assert VOLUME not in (merged.get("volumes") or {})
    assert not [m for m in _mounts(merged["services"]["alertmanager"]) if m.get("target") == AM_TPL]


def _env_of(spec: dict[str, Any]) -> dict[str, str]:
    raw = (spec or {}).get("environment") or {}
    if isinstance(raw, list):
        return dict(item.split("=", 1) for item in raw if "=" in item)
    return {k: str(v) for k, v in raw.items()}


@pytest.mark.parametrize("name", ["community", "lab-standard", "lab-ha"])
def test_the_mail_engine_knows_the_box_own_addresses(renders, name: str) -> None:
    env = _env_of(renders[name]["services"]["mail-engine"])
    assert env.get("SWG_MGMT_IP") == PLANES["SWG_MGMT_IP"] and env.get("SWG_DATA_IP") == PLANES["SWG_DATA_IP"]


@pytest.mark.parametrize("name", ["lite", "lab-lite"])
def test_lite_runs_no_mail_engine(renders, name: str) -> None:
    assert "mail-engine" not in renders[name]["services"]


# ---------- Lite identity: the same-run comparison with the base (ruling W9-5 LITE-PIN) ----------

BASE_BRANCH = (os.environ.get("GITHUB_BASE_REF") or "").strip() or "programme/r1.1.0"
RENDERER = ROOT / "tests/scripts/w9_5_lite_render.py"
LITE_NAMES = ("lite", "lab-lite")


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, timeout=120, check=False)


def _base_commit() -> str:
    """The merge-base of HEAD with the base branch (remote first), or a failure naming what is missing."""
    for ref in (f"origin/{BASE_BRANCH}", BASE_BRANCH):
        if _git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").returncode != 0:
            continue
        mb = _git("merge-base", "HEAD", ref)
        if mb.returncode == 0 and mb.stdout.strip():
            return mb.stdout.strip()
    pytest.fail(
        f"no base for the Lite comparison: neither origin/{BASE_BRANCH} nor {BASE_BRANCH} has a merge-base "
        "with HEAD (a shallow checkout needs the base branch history: actions/checkout fetch-depth: 0)"
    )


def _export(commit: str, dest: Path) -> Path:
    """``git archive`` of ``commit`` into ``dest/<repository name>`` (the project name stays the same)."""
    tree = dest / ROOT.name
    tree.mkdir(parents=True)
    tar = dest / "tree.tar"
    out = _git("archive", "--format=tar", "-o", str(tar), commit)
    assert out.returncode == 0, f"git archive {commit}: {out.stderr[-500:]}"
    with tarfile.open(tar) as tf:
        tf.extractall(tree, filter="data")
    tar.unlink()
    return tree


def _lite_of(tree: Path, out_dir: Path) -> dict[str, str]:
    out = out_dir / f"lite-{abs(hash(str(tree)))}.json"
    proc = subprocess.run([sys.executable, "-I", str(RENDERER), str(tree), str(out)], cwd=tree,
                          capture_output=True, text=True, timeout=600, check=False)  # fmt: skip
    assert proc.returncode == 0, f"Lite render of {tree}: {(proc.stdout + proc.stderr)[-2000:]}"
    return json.loads(out.read_text(encoding="utf-8"))


def _changed_lines(base: str, head: str) -> list[str]:
    diff = difflib.unified_diff(base.splitlines(), head.splitlines(), "base", "head", n=0, lineterm="")
    return [line for line in diff if line[:1] in "+-" and not line.startswith(("+++", "---"))]


def _compose_version() -> str:
    out = subprocess.run(["docker", "compose", "version", "--short"], capture_output=True, text=True, check=False)
    return out.stdout.strip() or "unknown"


@pytest.fixture(scope="module")
def lite_work(base_env, tmp_path_factory):
    work = tmp_path_factory.mktemp("w9-5-lite")
    yield work
    shutil.rmtree(work, ignore_errors=True)


@pytest.fixture(scope="module")
def base_lite(lite_work) -> tuple[str, dict[str, str]]:
    commit = _base_commit()
    return commit, _lite_of(_export(commit, lite_work / "base"), lite_work)


@pytest.mark.parametrize("name", LITE_NAMES)
def test_the_lite_render_is_the_bases(base_lite, lite_work, name: str) -> None:
    commit, base = base_lite
    head = _lite_of(ROOT, lite_work)
    changed = _changed_lines(base[name], head[name])
    assert not changed, (
        f"the rendered Lite compose ({name}) differs from the base {commit[:12]} (merge-base with {BASE_BRANCH}), "
        f"both rendered now with docker compose {_compose_version()}. Lite is frozen: find the change in the "
        "shared base, compose/layout/lite.yml, compose/packs/lite-pack.yml or the Lite argv "
        "(lib-community-compose.sh, deploy-appliance.sh --layout lite). Changed lines:\n" + "\n".join(changed[:60])
    )


def test_a_lite_change_is_caught_and_named(base_lite, lite_work) -> None:
    """Mutation: HEAD's tree with a new always-on service and one environment line added to a Lite
    service in compose/layout/lite.yml. Both Lite renders must differ from the base, naming both."""
    _commit, base = base_lite
    mutant = _export("HEAD", lite_work / "mutant")
    layout = mutant / "compose/layout/lite.yml"
    text = layout.read_text(encoding="utf-8")  # edited as text: the file uses compose tags (!override)
    env_list = re.search(r"(?m)^    environment:\n(?=      - )", text)
    assert env_list and "\nservices:\n" in text, "compose/layout/lite.yml changed shape: adapt the mutation"
    text = text[: env_list.end()] + "      - W9_5_LITE_MUTANT=1\n" + text[env_list.end() :]
    text = text.replace("\nservices:\n", "\nservices:\n  w9-5-lite-mutant:\n    image: busybox:1.36\n    network_mode: none\n", 1)
    layout.write_text(text, encoding="utf-8")
    got = _lite_of(mutant, lite_work)
    for name in LITE_NAMES:
        changed = _changed_lines(base[name], got[name])
        assert any("W9_5_LITE_MUTANT" in line for line in changed), (name, changed[:20])
        assert any('"w9-5-lite-mutant"' in line for line in changed), (name, changed[:20])


@pytest.fixture(scope="module")
def egress_renders(base_env) -> dict[str, dict[str, Any]]:
    tail = ("-f", OVERLAY)
    return {
        "community": _pack("community", base_env, tail),
        "lab-standard": _lab("standard", base_env, tail),
        "lab-ha": _lab("ha", base_env, tail),
        "lite": _pack("lite", base_env, tail),
    }


def _nets(spec: dict[str, Any]) -> dict[str, Any]:
    nets = (spec or {}).get("networks") or {}
    return {n: (v or {}) for n, v in nets.items()} if isinstance(nets, dict) else {n: {} for n in nets}


@pytest.mark.parametrize("name", ["community", "lab-standard", "lab-ha"])
def test_with_the_overlay_the_mail_engine_leaves_by_the_management_egress(egress_renders, name: str) -> None:
    me = egress_renders[name]["services"]["mail-engine"]
    prio = {n: int(v.get("gw_priority") or 0) for n, v in _nets(me).items()}
    assert EGRESS_NET in prio and prio[EGRESS_NET] > max([p for n, p in prio.items() if n != EGRESS_NET], default=-1), prio
    assert not [m for m in _mounts(me) if str(m.get("source") or "").startswith("/run/amastan")]
    assert not me.get("ports"), "the mail engine publishes no port"


@pytest.mark.parametrize("name", ["community", "lab-standard", "lab-ha"])
def test_without_the_overlay_the_mail_engine_is_off_the_bridge(renders, name: str) -> None:
    me = renders[name]["services"]["mail-engine"]
    assert EGRESS_NET not in _nets(me)
    assert EGRESS_NET not in (renders[name].get("networks") or {})


def test_the_lite_pack_with_the_overlay_has_no_mail_engine(egress_renders) -> None:
    assert "mail-engine" not in egress_renders["lite"]["services"]
