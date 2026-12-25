"""W9-5b part 4 (CTO ruling R1): Alertmanager's PagerDuty pages leave from the management address.

Design: docs/design/w9-5b-chat-backend.md §5. Written before the code: must fail on 45eb457f.

Alertmanager joins W9-1's management egress bridge (``mgmt-egress``: ``amastan-mgmt0``, no
masquerade, host SNAT to SWG_MGMT_IP only) the way the mail engine did in W9-5 round 6, on every
layout where it pages PagerDuty (the PagerDuty module, lib-modules.sh: every pack but the Lite pack (and lab layout lite)). Lite is frozen,
and the overlay ``compose/overlays/mgmt-egress.yml`` reaches the Lite live render, so the membership
is a second overlay-family file, ``compose/overlays/mgmt-egress-alertmanager.yml``, that the live
egress step appends right after the overlay only when the argv carries the PagerDuty module.

- Renders (``docker compose config`` only, never ``up``) of the live argv, through the real step:
  Community, Business, Company: Alertmanager's default route is the bridge; it keeps
  ``swg-network`` and its aliases; its published port is the one it has without the egress; no egress
  state mount. Its internal receivers (the mail engine webhook) and Prometheus share ``swg-network``
  with it, so they never use the bridge. Without the egress it is off the bridge.
- Lite (the Lite pack and lab ``--layout lite``, SSO on): the live render with the egress on is
  byte for byte the base's, each tree rendered with its own builder and its own step (the W9-5
  LITE-PIN method and normaliser, here for the live render; LITE-PIN itself is unchanged); a forced
  append of the new file on Lite is shown to fail that comparison, naming the bridge.
- The two live appenders: ``amastan_mgmt_egress_argv`` (both deploy scripts) and amastan-stack-up's
  inline step strip every form of both files and append the new one only with the egress on and the
  PagerDuty module in the argv; a family-named copy still fails closed.
- The path: the bridge's subnet is the one the host firewall SNATs to the management address and
  lets out by the management NIC only (W9-1's render, its fixture); PagerDuty's two endpoints are
  HTTPS host names (no address literal) that render-alertmanager-config.sh alone writes.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_w9_1e_export_egress_layouts import (  # noqa: E402
    EGRESS_SUBNET,
    FW_DATA_LINKED,
    FW_MGMT,
    _render,
    _snat_sources,
    fw,  # noqa: F401  (pytest fixture: W9-1's host firewall render, fake ip, never the host's rules)
    live_egress_argv,
)
from test_w9_1e_live_overlay_argv import _egress_step, _forms, _project, _stack_up  # noqa: E402
from test_w9_5_pagerduty_compose import _base_commit, _changed_lines, _compose_version, _export  # noqa: E402

OVERLAY = "compose/overlays/mgmt-egress.yml"
AM_OVERLAY = "compose/overlays/mgmt-egress-alertmanager.yml"
PD_MODULE = "compose/modules/alertmanager-pagerduty.yml"
EGRESS_NET = "mgmt-egress"
BRIDGE = "amastan-mgmt0"
PAGES = ["community", "business", "ha"]
RENDERER = ROOT / "tests/scripts/w9_5b_lite_egress_render.py"
LITE_NAMES = ("lite", "lab-lite")


def _nets(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    nets = (spec or {}).get("networks") or {}
    return {n: (v or {}) for n, v in nets.items()} if isinstance(nets, dict) else {n: {} for n in nets}


def _prio(spec: dict[str, Any]) -> dict[str, int]:
    return {n: int(v.get("gw_priority") or 0) for n, v in _nets(spec).items()}


@pytest.fixture(scope="module")
def compose_env() -> dict[str, str]:
    if not shutil.which("docker"):
        pytest.fail("docker CLI required to render the layouts (docker compose config); cannot verify")
    from compose_config_test import build_compose_test_env

    return build_compose_test_env()


@pytest.fixture(scope="module")
def live(compose_env) -> dict[str, dict[str, Any]]:
    return {layout: _render(layout, compose_env) for layout in [*PAGES, "community-lite"]}


@pytest.fixture(scope="module")
def stored(compose_env) -> dict[str, dict[str, Any]]:
    return {layout: _render(layout, compose_env, egress=False) for layout in PAGES}


# ---------- the renders ----------


@pytest.mark.parametrize("layout", PAGES)
def test_alertmanager_leaves_by_the_management_egress_where_it_pages_pagerduty(live, stored, layout: str) -> None:
    services = live[layout]["services"]
    am = services["alertmanager"]
    mounts = [m for m in am.get("volumes") or [] if isinstance(m, dict)]
    assert any(m.get("source") == "alertmanager_pagerduty" for m in mounts), f"{layout}: Alertmanager does not page here"
    prio = _prio(am)
    assert EGRESS_NET in prio, f"{layout}: alertmanager networks {sorted(prio)}"
    assert prio[EGRESS_NET] > max([p for n, p in prio.items() if n != EGRESS_NET], default=-1), (
        f"{layout}: Alertmanager's default route is not {EGRESS_NET}: {prio}"
    )
    aliases = set((_nets(am).get("swg-network") or {}).get("aliases") or [])
    assert {"alertmanager", "swg-alertmanager"} <= aliases, f"{layout}: Alertmanager left swg-network or its aliases: {aliases}"
    assert not [m for m in mounts if str(m.get("source") or "").startswith("/run/amastan")], (
        f"{layout}: only the exporter reads the egress state"
    )
    assert am.get("ports") == stored[layout]["services"]["alertmanager"].get("ports"), f"{layout}: the egress changed its port"


@pytest.mark.parametrize("layout", PAGES)
def test_without_the_egress_alertmanager_is_off_the_bridge(stored, layout: str) -> None:
    assert EGRESS_NET not in _nets(stored[layout]["services"]["alertmanager"])
    assert EGRESS_NET not in (stored[layout].get("networks") or {})


def _internal_receivers() -> set[str]:
    """Compose service names Alertmanager posts to (http://<service>:<port>/...) in its shipped configs."""
    hosts: set[str] = set()
    for f in sorted((ROOT / "monitoring/alertmanager").glob("alertmanager*.y*ml*")):
        hosts |= set(re.findall(r"url:\s*['\"]?http://([a-z][a-z0-9-]*):\d+/", f.read_text(encoding="utf-8")))
    return hosts


@pytest.mark.parametrize("layout", PAGES)
def test_alertmanager_meets_its_receivers_and_prometheus_off_the_bridge(live, layout: str) -> None:
    """Its internal receivers and the Prometheus that alerts it reach it by a network they share that
    is not the bridge (a connected route; the bridge drops container ranges)."""
    services = live[layout]["services"]
    receivers = _internal_receivers()
    assert "mail-engine" in receivers, f"the mail engine webhook moved: {receivers}"
    am = set(_nets(services["alertmanager"])) - {EGRESS_NET}
    peers = [n for n in receivers if n in services]
    peers += [n for n, s in services.items() if "alertmanager" in (s.get("depends_on") or {})]
    assert peers, f"{layout}: nothing talks to Alertmanager in this render"
    for name in sorted(set(peers)):
        shared = am & (set(_nets(services[name])) - {EGRESS_NET})
        assert shared, f"{layout}: {name} shares no network with Alertmanager but the bridge"


def test_alertmanager_stays_off_the_bridge_on_community_lite(live) -> None:
    services = live["community-lite"]["services"]
    assert "alertmanager" in services, "Community lite runs Alertmanager"
    assert EGRESS_NET not in _nets(services["alertmanager"]), "Lite is frozen: Alertmanager joined the bridge there"


# ---------- Lite: the live render (egress on) is the base's ----------


def _lite_live_of(tree: Path, out_dir: Path) -> dict[str, str]:
    out = out_dir / f"lite-live-{abs(hash(str(tree)))}.json"
    proc = subprocess.run([sys.executable, "-I", str(RENDERER), str(tree), str(out)], cwd=tree,
                          capture_output=True, text=True, timeout=600, check=False)  # fmt: skip
    assert proc.returncode == 0, f"Lite live render of {tree}: {(proc.stdout + proc.stderr)[-2000:]}"
    return json.loads(out.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def lite_work(tmp_path_factory):
    work = tmp_path_factory.mktemp("w9-5b-lite-live")
    yield work
    shutil.rmtree(work, ignore_errors=True)


@pytest.fixture(scope="module")
def base_lite_live(lite_work) -> tuple[str, dict[str, str]]:
    commit = _base_commit()
    return commit, _lite_live_of(_export(commit, lite_work / "base"), lite_work)


@pytest.mark.parametrize("name", LITE_NAMES)
def test_the_lite_live_render_is_the_bases(base_lite_live, lite_work, name: str) -> None:
    commit, base = base_lite_live
    head = _lite_live_of(ROOT, lite_work)
    assert f'"{EGRESS_NET}"' in head[name], f"{name}: the live render has no egress: the step did not run"
    changed = _changed_lines(base[name], head[name])
    assert not changed, (
        f"the Lite live render ({name}, egress on, SSO on) differs from the base {commit[:12]}, both rendered now "
        f"with docker compose {_compose_version()}. Lite is frozen. Changed lines:\n" + "\n".join(changed[:60])
    )


def test_a_forced_alertmanager_append_on_lite_is_caught(base_lite_live, lite_work) -> None:
    """Mutation: HEAD's tree whose step appends the new file on every layout (Lite included). The
    Lite live renders must differ from the base, and the difference names the bridge."""
    _commit, base = base_lite_live
    mutant = _export("HEAD", lite_work / "mutant")
    lib = mutant / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
    text = lib.read_text(encoding="utf-8")
    hook = '    out+=(-f "$PREP_MGMT_EGRESS_OVERLAY")\n'
    assert text.count(hook) == 1, "lib-stack-prepare.sh: the overlay append moved: adapt the mutation"
    lib.write_text(text.replace(hook, hook + '    out+=(-f "$PREP_MGMT_EGRESS_ALERTMANAGER")\n', 1), encoding="utf-8")
    got = _lite_live_of(mutant, lite_work)
    for name in LITE_NAMES:
        changed = _changed_lines(base[name], got[name])
        assert any(f'"{EGRESS_NET}"' in line for line in changed), (name, changed[:20])


# ---------- the deploy scripts' step (lib-stack-prepare.sh) ----------

AM_BODY = "services:\n  alertmanager:\n    networks: {mgmt-egress: {gw_priority: 100}}\n"
BASE_ARGV = "docker compose -p swg-project -f docker-compose.yml -f docker-compose.lab-appliance.yml --profile appliance"


def _am_project(root: Path) -> Path:
    _project(root)
    (root / AM_OVERLAY).write_text(AM_BODY, encoding="utf-8")
    (root / "compose/modules").mkdir(parents=True, exist_ok=True)
    (root / PD_MODULE).write_text("services: {}\n", encoding="utf-8")
    aliases = root.parent / f"{root.name}-aliases"
    (aliases / "am-sym.yml").symlink_to(root / AM_OVERLAY)
    os.link(root / AM_OVERLAY, aliases / "am-hard.yml")
    return root


def _am_forms(root: Path) -> dict[str, list[str]]:
    aliases = root.parent / f"{root.name}-aliases"
    return {
        "plain": ["-f", AM_OVERLAY],
        "absolute": ["-f", str(root / AM_OVERLAY)],
        "unclean": ["-f", "compose//overlays/./mgmt-egress-alertmanager.yml"],
        "long_flag_eq": ["--file=" + AM_OVERLAY],
        "short_flag_eq": ["-f=" + str(root / AM_OVERLAY)],
        "symlink_alias": ["-f", str(aliases / "am-sym.yml")],
        "hardlink_alias": ["-f", str(aliases / "am-hard.yml")],
    }


AM_FORMS = ["plain", "absolute", "unclean", "long_flag_eq", "short_flag_eq", "symlink_alias", "hardlink_alias"]
PD_FORMS = {"relative": PD_MODULE, "absolute": None, "dot_slash": "./" + PD_MODULE}


@pytest.mark.parametrize("pd_form", list(PD_FORMS))
@pytest.mark.parametrize("switch", ["on", "off", None], ids=["on", "off", "unset"])
def test_the_step_appends_alertmanager_after_the_overlay_only_where_it_pages(tmp_path: Path, switch: str | None, pd_form: str) -> None:
    root = _am_project(tmp_path / "proj")
    pd = PD_FORMS[pd_form] or str(root / PD_MODULE)
    words = BASE_ARGV.split()  # after "-f docker-compose.yml": every -f keeps its own value
    argv = " ".join([*words[:6], "-f", pd, *words[6:]])
    proc = _egress_step(root, argv, switch)
    assert proc.returncode == 0, proc.stderr[-1500:]
    tail = ["-f", OVERLAY, "-f", AM_OVERLAY] if switch == "on" else []
    assert proc.stdout.split() == argv.split() + tail, f"{switch}/{pd_form}: {proc.stdout.split()}"


@pytest.mark.parametrize("switch", ["on", "off"])
def test_the_step_never_appends_alertmanager_without_the_pagerduty_module(tmp_path: Path, switch: str) -> None:
    """Lite: no PagerDuty module in the argv, so the overlay alone (the base's behaviour; a guard that
    passes before by design)."""
    root = _am_project(tmp_path / "proj")
    proc = _egress_step(root, BASE_ARGV, switch)
    assert proc.returncode == 0, proc.stderr[-1500:]
    assert proc.stdout.split() == BASE_ARGV.split() + (["-f", OVERLAY] if switch == "on" else [])


@pytest.mark.parametrize("form", AM_FORMS)
@pytest.mark.parametrize("pagerduty", [True, False], ids=["pagerduty", "lite"])
@pytest.mark.parametrize("switch", ["on", "off"])
def test_the_step_strips_every_form_of_the_alertmanager_file(tmp_path: Path, form: str, pagerduty: bool, switch: str) -> None:
    root = _am_project(tmp_path / "proj")
    words = BASE_ARGV.split()
    pd = ["-f", PD_MODULE] if pagerduty else []
    clean = [*words[:6], *pd, *words[6:]]
    alias = _am_forms(root)[form]
    baked = " ".join([*words[:6], *alias, *pd, *_forms(root)["plain"], *words[6:], *alias])
    proc = _egress_step(root, baked, switch)
    assert proc.returncode == 0, proc.stderr[-1500:]
    tail = (["-f", OVERLAY] + (["-f", AM_OVERLAY] if pagerduty else [])) if switch == "on" else []
    assert proc.stdout.split() == clean + tail, f"{form}/{switch}: {proc.stdout.split()}"


@pytest.mark.parametrize("token", ["family_copy", "joined_short", "unresolvable_family"])
def test_a_family_name_the_step_cannot_place_still_stops_the_deploy(tmp_path: Path, token: str) -> None:
    """Guard (passes before by design): the new file widens the family by one exact file, nothing else."""
    root = _am_project(tmp_path / "proj")
    if token == "family_copy":
        copy = tmp_path / "elsewhere/mgmt-egress-alertmanager.yml"
        copy.parent.mkdir()
        copy.write_text(AM_BODY, encoding="utf-8")
        arg = f"-f {copy}"
    elif token == "joined_short":
        arg = "-f" + AM_OVERLAY
    else:
        arg = "-f compose/overlays/mgmt-egress-alertmanager-old.yml"
    proc = _egress_step(root, f"{BASE_ARGV} -f {PD_MODULE} {arg}", "on")
    assert proc.returncode != 0 and "mgmt_egress_overlay_unparsed" in proc.stderr, proc.stdout + proc.stderr[-1500:]


# ---------- amastan-stack-up's own step ----------


def _am_files() -> dict[str, str]:
    return {f"opt/amastan/{AM_OVERLAY}": AM_BODY, f"opt/amastan/{PD_MODULE}": "services: {}\n"}


def _prepare_argv(state: Path) -> list[str]:
    return (state / "prepare-argv").read_text(encoding="utf-8").split()


@pytest.mark.parametrize("verify_rc", [0, 1], ids=["verified", "not_verified"])
@pytest.mark.parametrize("baked", ["pd", "pd_and_files", "lite", "lite_and_files"])
def test_stack_up_appends_alertmanager_after_the_overlay_only_where_it_pages(tmp_path: Path, baked: str, verify_rc: int) -> None:
    pagerduty = baked.startswith("pd")
    tokens = ["-f", PD_MODULE] if pagerduty else []
    if baked.endswith("_and_files"):
        tokens = ["-f", AM_OVERLAY, *tokens, "--file=" + OVERLAY, "-f", "./" + AM_OVERLAY]
    proc, state = _stack_up(tmp_path, baked=tokens, verify_rc=verify_rc, files=_am_files())
    assert proc.returncode == 0, proc.stderr[-2000:]
    argv = _prepare_argv(state)
    if verify_rc == 0:
        want = ["-f", OVERLAY] + (["-f", AM_OVERLAY] if pagerduty else [])
        assert argv[-len(want):] == want, f"{baked}: {argv}"
        assert argv.count(OVERLAY) == 1 and argv.count(AM_OVERLAY) == (1 if pagerduty else 0), argv
    else:
        assert not [a for a in argv if "mgmt-egress" in a], f"{baked}: egress files with the verify failed: {argv}"
    assert (PD_MODULE in argv) == pagerduty, argv


def test_stack_up_refuses_a_family_copy_of_the_alertmanager_file(tmp_path: Path) -> None:
    """Guard (passes before by design)."""
    copy = tmp_path / "elsewhere/mgmt-egress-alertmanager.yml"
    files = {**_am_files(), "elsewhere/mgmt-egress-alertmanager.yml": AM_BODY}
    proc, state = _stack_up(tmp_path, baked=["-f", PD_MODULE, "-f", str(copy)], verify_rc=0, files=files)
    assert proc.returncode != 0 and "mgmt_egress_overlay_unparsed" in proc.stderr, proc.stderr[-2000:]
    calls = state / "calls.log"
    assert not calls.exists() or " up -d" not in calls.read_text(encoding="utf-8"), "compose up ran"


# ---------- the path a page takes ----------


def test_a_page_leaves_by_the_bridge_that_the_host_firewall_snats_to_the_management_address(live, fw) -> None:
    """Alertmanager's default route is the bridge (above); the bridge is the /28 that the host
    firewall rewrites to SWG_MGMT_IP and lets out by the management NIC only (W9-1's render)."""
    for layout in PAGES:
        net = (live[layout].get("networks") or {})[EGRESS_NET]
        assert (net.get("driver_opts") or {}).get("com.docker.network.bridge.name") == BRIDGE, layout
        assert [c.get("subnet") for c in (net.get("ipam") or {}).get("config") or []] == [EGRESS_SUBNET], layout
    r = fw("linked", "render")
    assert r.returncode == 0, r.stderr
    assert _snat_sources(r.stdout) == [FW_MGMT], _snat_sources(r.stdout)
    assert f"--to-source {FW_DATA_LINKED}" not in r.stdout
    assert re.search(rf"(?m)^-A AMASTAN-FWD -i {BRIDGE} ! -o ens3 -j DROP$", r.stdout), "a page could leave by another NIC"


def test_pagerduty_endpoints_are_https_host_names_written_by_the_render_script_only() -> None:
    """What a page dials: one of PagerDuty's two Events API v2 host names on 443 (resolved by Docker's
    DNS from the container, so the lookup also leaves by the bridge), never an address literal."""
    script = (ROOT / "scripts/render-alertmanager-config.sh").read_text(encoding="utf-8")
    urls = dict(re.findall(r"(?m)^PAGERDUTY_(US|EU)=(\S+)$", script))
    assert urls == {
        "US": "https://events.pagerduty.com/v2/enqueue",
        "EU": "https://events.eu.pagerduty.com/v2/enqueue",
    }, urls
    tpl = (ROOT / "monitoring/alertmanager/alertmanager.pagerduty.yml.tpl").read_text(encoding="utf-8")
    assert re.findall(r"(?m)^\s*url:\s*(https://\S+)$", tpl) == [urls["US"]], "the template's one PagerDuty URL moved"
    for url in urls.values():
        host = url.split("/")[2]
        assert not re.fullmatch(r"[\d.]+|\[.*\]", host) and ":" not in host, url
