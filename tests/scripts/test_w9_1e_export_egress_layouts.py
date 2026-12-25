"""W9-1e round 2: SIEM exports leave from the management address, on every layout.

Design: docs/design/w9-1-siem-tls.md §12. Written before the code: must fail on 6c46734a.

Per layout (Community lite, Community, Business = ``--layout standard``, Company HA), from the real
render of that layout with single sign-on on (compose profile ``sso``):
- exactly one service sends exports (``SWG_SIEM_EXPORTER=1``): ``siem-exporter``;
- its default route is the management egress bridge ``amastan-mgmt0`` (no masquerade, fixed /28);
- the bridge members are exactly {siem-exporter, keycloak, keycloak-init} (W9-4 ruling: Keycloak
  reaches a customer identity provider from the management address), plus mail-engine where the
  layout runs it (W9-5, CTO ruling after W9-1: chat alerts and relay mail) and alertmanager where it
  pages PagerDuty (W9-5b, CTO ruling R1: every layout but Community lite), each with that bridge as
  its default route; no sidecar (classifier page fetches), Envoy, HAProxy or tls-bump is on it;
- every sidecar is told not to export in process and carries SWG_MGMT_IP, so the egress gate
  binds even if the in-process switch is turned on (R3 item 4);
- the exporter starts after Mongo and Redis, has a healthcheck that needs no listener, restarts;
- the host firewall render rewrites what leaves ``amastan-mgmt0`` to SWG_MGMT_IP, never the data
  address, and drops it when the management plane is not open or the subnet overlaps something
  (R3 item 10: ``render-egress-state`` prints what refresh writes to mgmt-egress.json).
So the source address of an export is SWG_MGMT_IP. Compose is rendered with ``docker compose config``
(render only: no container starts). The firewall is rendered with fake ``ip`` and ``docker``
commands (no host change).

R4 (design §14): the HA render is the HA shape (sidecar-b, triton; triton never on the bridge);
the exporter mounts the box public-key volume read-only and never the private key; the close of
the egress gate is debounced (ready -> degraded for under 60 s, SNAT kept -> not_ready), with a
test clock and a test-only previous state; the staged release notes name the sign-in pause.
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

FW = ROOT / "packaging/host/firewall/amastan-host-firewall.sh"
# Ruling W9-1 GATE-ROOT: the firewall's W9-1e test paths (state file, writer, checker, clock) are
# honoured only under the disposable-VM marker; the render runs under it unless a test says not.
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"
TEST_ENV_HELPER = ROOT / "scripts/productization/amastan-test-env.sh"
BRIDGE = "amastan-mgmt0"
EGRESS_NET = "mgmt-egress"
EGRESS_SUBNET = "172.31.4.0/28"
FW_MGMT, FW_DATA_LINKED, FW_DATA_ISOLATED = "10.0.2.15", "10.0.2.16", "10.0.3.15"
NEVER_ON_EGRESS = re.compile(r"^(sidecar|envoy|haproxy$|tls-bump$|triton$)")
# W9-1e + W9-4 rulings: the only members of the management egress bridge.
EGRESS_MEMBERS = {"siem-exporter", "keycloak", "keycloak-init"}
# W9-5 (CTO ruling after W9-1): the mail engine joins on every layout that runs it (not Community lite).
MAIL_ENGINE_LAYOUTS = {"community", "business", "ha"}
# W9-5b (CTO ruling R1): Alertmanager joins where it pages PagerDuty: every layout that carries the
# PagerDuty module (lib-modules.sh: every pack but the Lite pack (and lab layout lite)). Community lite runs Alertmanager but stays frozen.
ALERTMANAGER_LAYOUTS = {"community", "business", "ha"}

FAKE_IP = r"""#!/usr/bin/env bash
# ip -o -4 addr show to <ip>; ip -o link show dev <if>; ip -4 route show default [dev <if>]
if [[ "$1 $2 $3 $4 $5" == "-o -4 addr show to" ]]; then
  while read -r addr ifc; do
    [[ $addr == "$6" ]] && printf '2: %s    inet %s/24 brd + scope global %s\\       valid_lft forever\n' "$ifc" "$addr" "$ifc"
  done <"$FAKE_IP_MAP"
  exit 0
fi
if [[ "$1 $2 $3 $4" == "-o link show dev" ]]; then
  printf '3: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP mode DEFAULT\n' "$5"
  exit 0
fi
if [[ "$1 $2 $3 $4" == "-4 route show default" ]]; then
  echo "default via 10.0.2.1 dev ens3 proto dhcp src 10.0.2.15 metric 100"
  exit 0
fi
# Live inputs of the overlap check (check_mgmt_egress_subnet.py --live): routes and addresses.
if [[ "$*" == "-j -4 route show table all" ]]; then
  if [[ -n ${FAKE_ROUTES_JSON:-} ]]; then cat "$FAKE_ROUTES_JSON"; else echo '[]'; fi
  exit 0
fi
if [[ "$*" == "-j -4 addr show" ]]; then
  echo '[]'
  exit 0
fi
exit 1
"""

FAKE_DOCKER = r"""#!/usr/bin/env bash
# docker network ls -q; docker network inspect <id>...  (overlap check, live Docker networks)
if [[ "$1 $2 $3" == "network ls -q" ]]; then
  [[ -n ${FAKE_DOCKER_NETS:-} ]] && python3 -c 'import json,sys; [print(n["Id"]) for n in json.load(open(sys.argv[1]))]' "$FAKE_DOCKER_NETS"
  exit 0
fi
if [[ "$1 $2" == "network inspect" ]]; then
  cat "$FAKE_DOCKER_NETS"
  exit 0
fi
exit 1
"""


# ---------- host firewall render (fake ip, temp runtime env; never the host's rules) ----------


@pytest.fixture(scope="module")
def fw(tmp_path_factory) -> Any:
    work = tmp_path_factory.mktemp("w9e-fw")
    (work / "bin").mkdir()
    ip = work / "bin" / "ip"
    ip.write_text(FAKE_IP, encoding="utf-8")
    ip.chmod(0o755)
    docker = work / "bin" / "docker"
    docker.write_text(FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    (work / "ipmap").write_text(
        f"{FW_MGMT} ens3\n{FW_DATA_LINKED} ens3\n{FW_DATA_ISOLATED} ens4\n", encoding="utf-8"
    )

    def _env(name: str, mgmt: str, data: str, *extra: str) -> Path:
        p = work / f"{name}.env"
        lines = [f"SWG_MGMT_IP='{mgmt}'" if mgmt else "", f"SWG_DATA_IP='{data}'" if data else "", *extra]
        lines += ["ADMIN_UI_SCHEME='https'", "SWG_LICENSE_KEY_FILE='/etc/amastan/swg-license.key'"]
        p.write_text("\n".join(x for x in lines if x) + "\n", encoding="utf-8")
        return p

    envs = {
        "linked": _env("linked", FW_MGMT, FW_DATA_LINKED),
        "isolated": _env("isolated", FW_MGMT, FW_DATA_ISOLATED),
        "none": _env("none", "", ""),
        "linked_lan": _env("linked_lan", FW_MGMT, FW_DATA_LINKED, "SWG_CUSTOMER_LANS='10.9.0.0/16,172.31.4.0/24'"),
    }

    def run(
        name: str,
        *args: str,
        setup_done: bool = True,
        routes: Any = None,
        docker_nets: Any = None,
        prior: Any = None,
        now: int | None = None,
        marker: bool = True,
        script: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        done = work / f"setup.done.{name}"
        done.unlink(missing_ok=True)
        if setup_done:
            done.write_text("", encoding="utf-8")
        env = {
            **os.environ,
            "PATH": f"{work / 'bin'}:{os.environ.get('PATH', '')}",
            "FAKE_IP_MAP": str(work / "ipmap"),
            "AMASTAN_RUNTIME_ENV": str(envs[name]),
            "AMASTAN_SETUP_DONE": str(done),
            "AMASTAN_HOST_FIREWALL_STATE_DIR": str(work / "state"),
            # R4 item 8: the previous mgmt-egress.json (debounce input) and a test clock. Never the
            # host's /run/amastan file: with no prior given, the path points at nothing.
            "AMASTAN_MGMT_EGRESS_STATE": str(work / f"mgmt-egress-{name}.json"),
            # Never the host's /etc/amastan/lab-appliance (render does not need it; refuse_lab stays).
            "AMASTAN_LAB_MARKER": str(work / "no-lab-marker"),
        }
        state_file = work / f"mgmt-egress-{name}.json"
        state_file.unlink(missing_ok=True)
        if prior is not None:
            state_file.write_text(json.dumps(prior), encoding="utf-8")
        env.pop("AMASTAN_HOST_FIREWALL_NOW", None)
        if now is not None:
            env["AMASTAN_HOST_FIREWALL_NOW"] = str(now)
        for key, value in (("FAKE_ROUTES_JSON", routes), ("FAKE_DOCKER_NETS", docker_nets)):
            env.pop(key, None)
            if value is not None:
                f = work / f"{key.lower()}-{name}.json"
                f.write_text(json.dumps(value), encoding="utf-8")
                env[key] = str(f)
        for k in ("SWG_MGMT_IP", "SWG_DATA_IP", "ADMIN_UI_SCHEME", "SWG_ADMIN_FQDN"):
            env.pop(k, None)
        env.update(extra_env or {})
        argv = ([str(WITH_MARKER)] if marker else []) + ["bash", str(script or FW), *args]
        return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60)

    return run


def _snat_sources(render: str) -> list[str]:
    # Ruling W9-1 SNAT-FORM: nat POSTROUTING has no input interface, so the rule is matched on
    # the bridge's own subnet leaving by the management NIC (the subnet checker proves the
    # subnet is the bridge's alone). Any other SNAT line in the render fails the test.
    snat = re.findall(r"(?m)^-A .*-j SNAT\b.*$", render)
    form = re.compile(rf"^-A AMASTAN-SNAT -s {re.escape(EGRESS_SUBNET)} -o ens3 -j SNAT --to-source (\S+)$")
    bad = [line for line in snat if not form.match(line)]
    assert not bad, f"SNAT rule not in the ruled form: {bad}"
    return [form.match(line).group(1) for line in snat]


# ---------- compose render of each layout ----------


def _env_of(svc: dict[str, Any]) -> dict[str, str]:
    env = svc.get("environment") or {}
    if isinstance(env, list):
        return dict(item.split("=", 1) if "=" in item else (item, "") for item in env)
    return {k: "" if v is None else str(v) for k, v in env.items()}


def _nets_of(svc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    nets = svc.get("networks") or {}
    if isinstance(nets, list):
        return {n: {} for n in nets}
    return {n: (v or {}) for n, v in nets.items()}


@pytest.fixture(scope="module")
def compose_env() -> dict[str, str]:
    if not shutil.which("docker"):
        pytest.fail("docker CLI required to render the layouts (docker compose config); cannot verify")
    from compose_config_test import build_compose_test_env

    return build_compose_test_env()


OVERLAY = "compose/overlays/mgmt-egress.yml"
PREPARE_LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"


def live_egress_argv(argv: list[str], root: Path = ROOT) -> list[str]:
    """``argv`` as the live start paths run it with the egress on: the deploy scripts' real step
    (``amastan_mgmt_egress_argv``, lib-stack-prepare.sh, ``AMASTAN_MGMT_EGRESS=on``) from ``root``,
    the compose project directory (relative ``-f`` paths resolve there)."""
    env = {k: v for k, v in os.environ.items() if k != "AMASTAN_MGMT_EGRESS"}
    env["AMASTAN_MGMT_EGRESS"] = "on"
    assert not any(any(c.isspace() for c in a) for a in argv), f"the step splits on blanks: {argv}"
    proc = subprocess.run(
        ["bash", "-c", 'set -euo pipefail; ROOT=$1; log() { echo "log: $*" >&2; }; die() { echo "die: $*" >&2; exit 1; }; '
         'source "$2"; amastan_mgmt_egress_argv "$3"', "bash", str(root), str(root / PREPARE_LIB.relative_to(ROOT)),
         " ".join(argv)],
        cwd=root, env=env, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode == 0, f"the egress step failed: {proc.stderr[-1500:]}"
    return proc.stdout.split()


def _render(layout: str, env: dict[str, str], *, egress: bool = True) -> dict[str, Any]:
    """The layout's real render with single sign-on on (compose profile ``sso``), so Keycloak and
    keycloak-init are in it on every layout (CTO R3 correction: compose/layout/lite.yml:69-76).
    Community: the product path, SWG_SSO_ENABLED=1 makes lib-community-compose.sh add the profile.
    Business and HA: the lab deploy argv plus ``--profile sso``.

    R4g: ``mgmt-egress`` membership is the overlay ``compose/overlays/mgmt-egress.yml``. The argv
    builders (setup, ``--print-compose``) never add it; only the live start paths append it, last,
    after their own host-firewall check (deploy-lab-appliance-ha.sh, deploy-appliance.sh,
    amastan-stack-up; tests/scripts/test_w9_1e_live_overlay_argv.py). So the render appends it the
    same way: through that step itself (``live_egress_argv``), so the render carries every file it
    appends (W9-5b R1: Alertmanager's, after the overlay). ``egress=False`` is a box without the host
    firewall (the lab)."""
    from compose_config_test import (
        appliance_pack_argv,
        compose_argv_with_env_file,
        deploy_print_compose_argv,
        pack_sku_mem_limits,
        run_compose_config,
    )

    def live(argv: list[str]) -> list[str]:
        return live_egress_argv(argv) if egress else argv

    if layout in ("community-lite", "community"):
        pack = "lite" if layout == "community-lite" else "community"
        child = {**env, **pack_sku_mem_limits(pack), "SWG_SSO_ENABLED": "1"}
        argv = appliance_pack_argv(pack, child)
        assert " --profile sso " in f" {' '.join(argv)} ", f"{layout}: the sso profile is not on: {argv}"
        assert OVERLAY not in argv, f"{layout}: the setup argv must never carry the overlay: {argv}"
        return run_compose_config(live(compose_argv_with_env_file(argv)), child)
    if layout in ("business", "ha"):
        argv = deploy_print_compose_argv(layout="standard" if layout == "business" else "ha")
        assert OVERLAY not in argv, f"{layout}: --print-compose must never carry the overlay: {argv}"
        return run_compose_config(live([*compose_argv_with_env_file(argv), "--profile", "sso"]), env)
    raise ValueError(layout)


LAYOUTS = ["community-lite", "community", "business", "ha"]


@pytest.mark.parametrize("layout", LAYOUTS)
def test_exports_leave_from_the_management_address(layout: str, compose_env, fw) -> None:
    cfg = _render(layout, compose_env)
    services: dict[str, Any] = cfg["services"]
    assert "sidecar-a" in services and "envoy-a" in services, f"{layout}: render is not the product stack"
    if layout == "ha":
        # R4 item 7: the HA shape itself, so a mis-rendered HA cannot pass the egress pins.
        assert {"sidecar-b", "triton"} <= set(services), f"ha: not the HA shape: {sorted(services)}"
        assert EGRESS_NET not in _nets_of(services["triton"]), "ha: triton must never use the management egress"

    exporters = sorted(n for n, s in services.items() if _env_of(s).get("SWG_SIEM_EXPORTER") == "1")
    assert exporters == ["siem-exporter"], f"{layout}: export senders {exporters}"
    exp = services["siem-exporter"]
    assert not exp.get("ports"), f"{layout}: the exporter listens on nothing"
    nets = _nets_of(exp)
    assert EGRESS_NET in nets, f"{layout}: exporter networks {sorted(nets)}"
    prio = {n: int(v.get("gw_priority") or 0) for n, v in nets.items()}
    others = [p for n, p in prio.items() if n != EGRESS_NET]
    assert prio[EGRESS_NET] > max(others, default=-1), f"{layout}: default route is not {EGRESS_NET}: {prio}"

    net = (cfg.get("networks") or {}).get(EGRESS_NET) or {}
    opts = net.get("driver_opts") or {}
    assert opts.get("com.docker.network.bridge.name") == BRIDGE, opts
    assert str(opts.get("com.docker.network.bridge.enable_ip_masquerade")).lower() == "false", opts
    subnets = [c.get("subnet") for c in ((net.get("ipam") or {}).get("config") or [])]
    assert subnets == [EGRESS_SUBNET], subnets

    for name, svc in services.items():
        if NEVER_ON_EGRESS.match(name):
            assert EGRESS_NET not in _nets_of(svc), f"{layout}: {name} must never use the management egress"
        if name.startswith("sidecar"):
            env_ = _env_of(svc)
            assert env_.get("SIEM_EXPORT_IN_PROCESS") == "0", f"{layout}: {name} would export in process"
            assert env_.get("SWG_MGMT_IP") == compose_env["SWG_MGMT_IP"], f"{layout}: {name} lacks SWG_MGMT_IP"

    # Host side: what leaves amastan-mgmt0 carries the management address, never the data one.
    r = fw("linked", "render")
    assert r.returncode == 0, r.stderr
    assert _snat_sources(r.stdout) == [FW_MGMT], f"{layout}: SNAT of {BRIDGE}: {_snat_sources(r.stdout)}"
    assert f"--to-source {FW_DATA_LINKED}" not in r.stdout
    assert re.search(rf"(?m)^-A AMASTAN-FWD -i {BRIDGE} ! -o ens3 -j DROP$", r.stdout), (
        f"{layout}: exports could leave by another interface"
    )


@pytest.mark.parametrize("egress", [True, False], ids=["egress", "no-egress"])
@pytest.mark.parametrize("layout", LAYOUTS)
def test_the_exporter_has_a_writable_prometheus_multiproc_dir(layout: str, egress: bool, compose_env) -> None:
    """The exporter runs the sidecar image (built, or amastan/sidecar on Community), whose ENV sets
    PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc, and it does write counter files there: the app
    modules it imports create metrics, and prometheus_client opens ``counter_<pid>.db`` in that
    directory (FileNotFoundError at import when it is missing). Its root is read-only and its /tmp
    is an empty tmpfs, so the directory must be a mount of its own, as for the other workers."""
    exp = _render(layout, compose_env, egress=egress)["services"]["siem-exporter"]
    d = _env_of(exp).get("PROMETHEUS_MULTIPROC_DIR")
    assert d == "/tmp/prom-multiproc", f"{layout}: exporter PROMETHEUS_MULTIPROC_DIR {d!r}"
    tmpfs = [str(t).split(":")[0] for t in (exp.get("tmpfs") or [])]
    targets = [v.get("target") for v in _volumes(exp)]
    assert d in tmpfs or d in targets, f"{layout}: {d} has no tmpfs or volume (tmpfs {tmpfs}, volumes {targets})"
    assert exp.get("read_only") is True, f"{layout}: the exporter root must stay read-only"


@pytest.mark.parametrize("egress", [True, False], ids=["egress", "no-egress"])
@pytest.mark.parametrize("layout", ["community-lite", "community"])
def test_every_community_service_runs_a_preloaded_image(layout: str, egress: bool, compose_env) -> None:
    """amastan-stack-up starts the product with ``up -d --no-build --pull never``: a service with no
    ``image`` (only ``build``) cannot start there, and the preloaded-image check skips it without a
    word (lib-verify-preloaded-images.sh). The exporter is built from sidecar/Dockerfile, so it runs
    the product's amastan/sidecar image, as sidecar-a does."""
    services: dict[str, Any] = _render(layout, compose_env, egress=egress)["services"]
    assert "siem-exporter" in services, f"{layout}: no exporter in {sorted(services)}"
    no_image = sorted(n for n, s in services.items() if not str(s.get("image") or "").strip())
    assert no_image == [], f"{layout}: services with no image (built on the box, or not at all): {no_image}"
    assert services["siem-exporter"]["image"] == services["sidecar-a"]["image"], (
        f"{layout}: exporter image {services['siem-exporter']['image']!r} is not sidecar-a's"
    )


@pytest.mark.parametrize("layout", LAYOUTS)
def test_the_exporter_knows_both_box_addresses(layout: str, compose_env) -> None:
    """Ruling W9-1 OWN-ADDR: the exporter refuses a destination that resolves to the box's own
    management or data address, so it carries both (SWG_MGMT_IP was already required)."""
    for k in ("SWG_MGMT_IP", "SWG_DATA_IP"):
        assert compose_env.get(k), f"fixture: the compose test env has no {k}; cannot verify"
    env_ = _env_of(_render(layout, compose_env)["services"]["siem-exporter"])
    assert env_.get("SWG_MGMT_IP") == compose_env["SWG_MGMT_IP"], f"{layout}: exporter SWG_MGMT_IP {env_.get('SWG_MGMT_IP')!r}"
    assert env_.get("SWG_DATA_IP") == compose_env["SWG_DATA_IP"], f"{layout}: exporter SWG_DATA_IP {env_.get('SWG_DATA_IP')!r}"


@pytest.mark.parametrize("layout", LAYOUTS)
def test_the_egress_bridge_members_are_the_exporter_and_keycloak_only(layout: str, compose_env) -> None:
    """W9-4 ruling folded in R3 item 15: Keycloak reaches a customer identity provider from the
    management address, through the same bridge, overlap check and SNAT. W9-5: so does the mail
    engine where the layout runs it. W9-5b (CTO ruling R1, the one ruled pin update): so does
    Alertmanager where it pages PagerDuty. Old set on Community, Business and Company:
    {siem-exporter, keycloak, keycloak-init, mail-engine}; new: the same plus alertmanager. Community
    lite: {siem-exporter, keycloak, keycloak-init}, unchanged. Nothing else joins."""
    services: dict[str, Any] = _render(layout, compose_env)["services"]
    assert {"keycloak", "keycloak-init"} <= set(services), f"{layout}: the sso render has no Keycloak"
    assert "siem-exporter" in services, f"{layout}: no exporter in {sorted(services)}"
    runs_mail = layout in MAIL_ENGINE_LAYOUTS
    assert ("mail-engine" in services) == runs_mail, f"{layout}: mail-engine in the render: {not runs_mail}"
    members = {n for n, s in services.items() if EGRESS_NET in _nets_of(s)}
    assert "alertmanager" in services, f"{layout}: no alertmanager in {sorted(services)}"
    pages = layout in ALERTMANAGER_LAYOUTS
    expected = EGRESS_MEMBERS | ({"mail-engine"} if runs_mail else set()) | ({"alertmanager"} if pages else set())
    assert members == expected, f"{layout}: members {sorted(members)}"
    assert not [n for n in members if n.startswith("sidecar")], f"{layout}: a sidecar is on {EGRESS_NET}"
    for name in sorted(members):
        prio = {n: int(v.get("gw_priority") or 0) for n, v in _nets_of(services[name]).items()}
        others = [v for n, v in prio.items() if n != EGRESS_NET]
        assert prio[EGRESS_NET] > max(others, default=-1), f"{layout}: {name} default route is not {EGRESS_NET}: {prio}"
        if name != "siem-exporter":
            assert _env_of(services[name]).get("SWG_SIEM_EXPORTER") != "1", f"{layout}: {name} is not an exporter"


@pytest.mark.parametrize("layout", LAYOUTS)
def test_the_exporter_starts_after_its_stores_and_has_a_listener_free_healthcheck(layout: str, compose_env) -> None:
    """R3 item 14: start order, health and restart of the exporter."""
    services: dict[str, Any] = _render(layout, compose_env)["services"]
    exp, side = services["siem-exporter"], services["sidecar-a"]
    deps = exp.get("depends_on") or {}
    side_deps = side.get("depends_on") or {}
    stores = {n: v for n, v in side_deps.items() if re.match(r"^(mongo|redis)", n)}
    assert stores, f"{layout}: sidecar-a has no Mongo/Redis dependency to compare with"
    for name, cond in stores.items():
        assert name in deps, f"{layout}: the exporter does not wait for {name}"
        assert (deps[name] or {}).get("condition") == (cond or {}).get("condition"), (layout, name, deps[name], cond)
    hc = exp.get("healthcheck") or {}
    test = " ".join(hc.get("test") or []) if isinstance(hc.get("test"), list) else str(hc.get("test") or "")
    assert test and not hc.get("disable"), f"{layout}: the exporter has no healthcheck"
    assert not re.search(r"curl|wget|http|:\d{2,5}\b", test), f"{layout}: the healthcheck must not need a listener: {test}"
    assert exp.get("restart") in ("unless-stopped", "always"), f"{layout}: restart {exp.get('restart')}"


PUB_TARGET = "/var/lib/swg-box-pub"
PRIV_TARGET = "/var/lib/swg-box-key"


def _volumes(svc: dict[str, Any]) -> list[dict[str, Any]]:
    return [v for v in (svc.get("volumes") or []) if isinstance(v, dict)]


@pytest.mark.parametrize("layout", LAYOUTS)
def test_the_exporter_gets_the_box_public_key_only(layout: str, compose_env) -> None:
    """R4 item 4: the box key mount is the trust source for checkpoint frames. The exporter mounts
    the public-key volume read-only and never the private-key volume; each sealer (a service that
    holds the private key) mounts the public-key volume read-write to publish it.

    R4b item 5: exclusive on every layout. The read-write mounters are exactly the sealers, and the
    only read-only mounter is siem-exporter. A writer without the private key (Keycloak, say) could
    publish a key of its own, which the exporter would then advertise."""
    services: dict[str, Any] = _render(layout, compose_env)["services"]
    exp = services["siem-exporter"]
    vols = _volumes(exp)
    pub = [v for v in vols if v.get("target") == PUB_TARGET]
    assert pub and pub[0].get("source") == "box_public_key" and pub[0].get("read_only") is True, (
        f"{layout}: exporter public-key mount {pub}"
    )
    assert not [v for v in vols if v.get("source") == "box_key_data" or v.get("target") == PRIV_TARGET], (
        f"{layout}: the exporter must never mount the box private key"
    )
    env_ = _env_of(exp)
    assert "BOX_PRIVATE_KEY_PATH" not in env_, f"{layout}: no private key path in the exporter"
    assert env_.get("BOX_PUBLIC_PEM_PATH") == f"{PUB_TARGET}/box-public.pem", env_.get("BOX_PUBLIC_PEM_PATH")
    sealers = [n for n, svc in services.items() if any(v.get("source") == "box_key_data" for v in _volumes(svc))]
    assert sealers, f"{layout}: no service holds the box key"
    for name in sealers:
        pv = [v for v in _volumes(services[name]) if v.get("source") == "box_public_key"]
        assert pv and pv[0].get("target") == PUB_TARGET and not pv[0].get("read_only"), (
            f"{layout}: {name} holds the box key but cannot publish its public half: {pv}"
        )
        assert _env_of(services[name]).get("BOX_PUBLIC_PEM_PATH") == f"{PUB_TARGET}/box-public.pem", name
    writers, readers = set(), set()
    for name, svc in services.items():
        for v in _volumes(svc):
            if v.get("source") == "box_public_key":
                (readers if v.get("read_only") is True else writers).add(name)
    assert writers == set(sealers), f"{layout}: box_public_key writers {sorted(writers)} != sealers {sorted(sealers)}"
    assert readers == {"siem-exporter"}, f"{layout}: box_public_key read-only mounters {sorted(readers)}"


EGRESS_DIR = "/run/amastan/egress"


@pytest.mark.parametrize("layout", LAYOUTS)
def test_the_exporter_mounts_the_egress_state_directory_read_only(layout: str, compose_env) -> None:
    """R4c item 1: a dedicated directory, read-only. Never the whole /run/amastan (other host
    state), never the single file: a file bind mount pins the inode, so the firewall's atomic
    rename would never be seen, and a missing file makes Docker create a directory in its place."""
    services: dict[str, Any] = _render(layout, compose_env)["services"]
    exp = services["siem-exporter"]
    run_mounts = [v for v in _volumes(exp) if str(v.get("source") or "").startswith("/run/amastan")]
    assert [(v.get("type"), v.get("source"), v.get("target"), v.get("read_only")) for v in run_mounts] == [
        ("bind", EGRESS_DIR, EGRESS_DIR, True)
    ], f"{layout}: exporter /run/amastan mounts {run_mounts}"
    assert not [v for v in _volumes(exp) if str(v.get("target") or "").endswith(".json")], f"{layout}: no single-file mount"
    assert _env_of(exp).get("SIEM_MGMT_EGRESS_STATE") == f"{EGRESS_DIR}/mgmt-egress.json", _env_of(exp).get(
        "SIEM_MGMT_EGRESS_STATE"
    )
    assert _env_of(exp).get("SWG_MGMT_EGRESS") == "on", f"{layout}: the overlay turns the egress on"
    others = sorted(
        n for n, svc in services.items() if n != "siem-exporter"
        and any(str(v.get("source") or "").startswith("/run/amastan/egress") for v in _volumes(svc))
    )  # fmt: skip
    assert others == [], f"{layout}: only the exporter reads the egress state: {others}"


# ---------- R4e item 1: no host firewall (the lab) -> no overlay: r1.1.0 networks, exporter held ----------

R110_KEYCLOAK_NETS = {"keycloak": {"keycloak-internal", "keycloak-db-net"}, "keycloak-init": {"keycloak-internal"}}


@pytest.mark.parametrize("layout", LAYOUTS)
def test_without_the_host_firewall_the_egress_bridge_is_not_rendered(layout: str, compose_env) -> None:
    """refuse_lab stays (W9 does not change the founder's lab firewall). Without the overlay no
    service joins mgmt-egress, the network is not defined, Keycloak keeps its r1.1.0 networks, and
    the exporter is there but held (SWG_MGMT_EGRESS=off: lab_no_host_firewall), with no state mount."""
    cfg = _render(layout, compose_env, egress=False)
    services: dict[str, Any] = cfg["services"]
    assert EGRESS_NET not in (cfg.get("networks") or {}), f"{layout}: {EGRESS_NET} defined without the host firewall"
    on_bridge = sorted(n for n, svc in services.items() if EGRESS_NET in _nets_of(svc))
    assert on_bridge == [], f"{layout}: on {EGRESS_NET} without the host firewall: {on_bridge}"
    for name, nets in R110_KEYCLOAK_NETS.items():
        assert set(_nets_of(services[name])) == nets, f"{layout}: {name} networks {sorted(_nets_of(services[name]))}"
    exp = services["siem-exporter"]
    assert _env_of(exp).get("SWG_MGMT_EGRESS") == "off", f"{layout}: exporter switch {_env_of(exp).get('SWG_MGMT_EGRESS')}"
    assert not [v for v in _volumes(exp) if str(v.get("source") or "").startswith("/run/amastan")], (
        f"{layout}: no egress state mount without the host firewall"
    )


# ---------- R3 item 10: an overlap after boot flips the state to not_ready and removes the SNAT ----------

OWN_ROUTE = {"dst": EGRESS_SUBNET, "dev": BRIDGE, "protocol": "kernel", "scope": "link"}
OWN_NET = {
    "Id": "own0",
    "Name": "swg-project_mgmt-egress",
    "IPAM": {"Config": [{"Subnet": EGRESS_SUBNET}]},
    "Options": {"com.docker.network.bridge.name": BRIDGE},
}


def _state(fw, name: str, **kw: Any) -> dict[str, Any]:
    r = fw(name, "render-egress-state", **kw)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_egress_state_is_ready_when_nothing_overlaps(fw) -> None:
    """Our own bridge route and network are not an overlap."""
    st = _state(fw, "linked", routes=[OWN_ROUTE], docker_nets=[OWN_NET])
    assert st == {"state": "ready", "src": FW_MGMT, "iface": "ens3", "subnet": EGRESS_SUBNET, "reason": None}, st


@pytest.mark.parametrize(
    "case,kw,reason",
    [
        (
            "host_route",
            {"routes": [OWN_ROUTE, {"dst": "172.31.4.0/26", "dev": "ens3", "protocol": "static"}], "docker_nets": [OWN_NET]},
            "subnet_collision:host_route:172.31.4.0/26",
        ),
        (
            "docker_network",
            {
                "routes": [OWN_ROUTE],
                "docker_nets": [
                    OWN_NET,
                    {"Id": "n1", "Name": "late_net", "IPAM": {"Config": [{"Subnet": "172.31.4.0/24"}]}, "Options": {}},
                ],
            },
            "subnet_collision:docker_network:late_net:172.31.4.0/24",
        ),
        ("customer_lan", {"routes": [OWN_ROUTE], "docker_nets": [OWN_NET]}, "subnet_collision:customer_lan:172.31.4.0/24"),
    ],
)
def test_a_late_overlap_flips_the_state_and_removes_the_snat(fw, case: str, kw: dict, reason: str) -> None:
    name = "linked_lan" if case == "customer_lan" else "linked"
    st = _state(fw, name, **kw)
    assert st.get("state") == "not_ready", st
    assert st.get("reason") == reason, st
    r = fw(name, "render", **kw)
    assert r.returncode == 0, r.stderr
    assert _snat_sources(r.stdout) == [], f"{case}: SNAT kept with an overlap"
    assert re.search(rf"(?m)^-A AMASTAN-FWD -i {BRIDGE} -j DROP$", r.stdout), f"{case}: the bridge must be dropped"


def test_without_the_management_plane_the_export_bridge_is_dropped(fw) -> None:
    r = fw("none", "render", "--boot", setup_done=False)
    assert r.returncode == 0, r.stderr
    assert _snat_sources(r.stdout) == [], "no SNAT without a management address"
    assert re.search(rf"(?m)^-A AMASTAN-FWD -i {BRIDGE} -j DROP$", r.stdout), "baseline must drop the export bridge"


def test_isolated_policy_routing_sends_exports_by_the_management_nic(fw) -> None:
    r = fw("isolated", "render")
    assert r.returncode == 0, r.stderr
    assert _snat_sources(r.stdout) == [FW_MGMT]
    assert f"--to-source {FW_DATA_ISOLATED}" not in r.stdout
    routes = fw("isolated", "render-egress-routes")
    assert routes.returncode == 0, routes.stderr
    assert re.search(rf"(?m)^ip rule add iif {BRIDGE} lookup amastan-mgmt$", routes.stdout), routes.stdout
    assert re.search(r"(?m)^ip route replace default via 10\.0\.2\.1 dev ens3 table amastan-mgmt$", routes.stdout)
    assert "ens4" not in routes.stdout, "the data NIC never carries exports"


# ---------- R4 item 8: the close is debounced (60 s); named states ready -> degraded -> not_ready ----------

T0 = 1_800_000_000
READY = {"state": "ready", "src": FW_MGMT, "iface": "ens3", "subnet": EGRESS_SUBNET, "reason": None}
OVERLAP = {
    "routes": [OWN_ROUTE, {"dst": "172.31.4.0/26", "dev": "ens3", "protocol": "static"}],
    "docker_nets": [OWN_NET],
}
OVERLAP_REASON = "subnet_collision:host_route:172.31.4.0/26"


def _degraded_since(since: int) -> dict[str, Any]:
    return {**READY, "state": "degraded", "reason": OVERLAP_REASON, "not_ready_since": since}


@pytest.mark.parametrize("plane", ["linked", "isolated"])
def test_a_not_ready_check_after_ready_is_degraded_and_keeps_the_snat(fw, plane: str) -> None:
    """Keycloak (directory sign-in) and the exporter share the bridge: a short failure of the
    check must not cut them. The first not-ready after ready is ``degraded``, the SNAT stays, on a
    one-NIC (linked) and a two-NIC (isolated) box alike (R4b item 7)."""
    st = _state(fw, plane, prior=READY, now=T0, **OVERLAP)
    assert st.get("state") == "degraded", st
    assert st.get("reason") == OVERLAP_REASON and st.get("not_ready_since") == T0, st
    r = fw(plane, "render", prior=READY, now=T0, **OVERLAP)
    assert r.returncode == 0, r.stderr
    assert _snat_sources(r.stdout) == [FW_MGMT], f"{plane}: the SNAT stays while degraded"
    assert not re.search(rf"(?m)^-A AMASTAN-FWD -i {BRIDGE} -j DROP$", r.stdout), f"{plane}: not dropped while degraded"
    assert re.search(rf"(?m)^-A AMASTAN-FWD -i {BRIDGE} ! -o ens3 -j DROP$", r.stdout), (
        f"{plane}: still only by the management NIC while degraded"
    )


def test_degraded_keeps_its_start_time_until_60_seconds(fw) -> None:
    st = _state(fw, "linked", prior=_degraded_since(T0), now=T0 + 59, **OVERLAP)
    assert (st.get("state"), st.get("not_ready_since")) == ("degraded", T0), st


def test_after_60_seconds_of_not_ready_the_gate_closes(fw) -> None:
    st = _state(fw, "linked", prior=_degraded_since(T0), now=T0 + 60, **OVERLAP)
    assert (st.get("state"), st.get("reason")) == ("not_ready", OVERLAP_REASON), st
    r = fw("linked", "render", prior=_degraded_since(T0), now=T0 + 60, **OVERLAP)
    assert r.returncode == 0, r.stderr
    assert _snat_sources(r.stdout) == [], "closed: SNAT removed"
    assert re.search(rf"(?m)^-A AMASTAN-FWD -i {BRIDGE} -j DROP$", r.stdout), "closed: bridge dropped"


def test_a_degraded_egress_that_recovers_is_ready_again(fw) -> None:
    st = _state(fw, "linked", prior=_degraded_since(T0), now=T0 + 30, routes=[OWN_ROUTE], docker_nets=[OWN_NET])
    assert st == READY, st


def test_a_closed_management_plane_closes_at_once(fw) -> None:
    """Not a transient: the operator (or setup) closed the plane. No debounce."""
    st = _state(fw, "none", prior=READY, now=T0, setup_done=False)
    assert st.get("state") == "not_ready", st
    assert st.get("reason") == "management_plane_closed", st


def test_a_first_check_with_no_ready_before_is_not_ready_at_once(fw) -> None:
    """Nothing was open, so nothing is held open: boot and first apply never start degraded."""
    st = _state(fw, "linked", prior=None, now=T0, **OVERLAP)
    assert (st.get("state"), st.get("reason")) == ("not_ready", OVERLAP_REASON), st


def _fw_copy_with_fixture_inputs(tmp_path: Path) -> Path:
    """W9-SEC1: the runtime env, setup.done, state directory and lab marker are test-gated too, so
    without the marker the real script would read the host's. This copy (in a tree with the fixed
    writer, checker and test-env helper beside it, as in a source checkout) takes those four fixture
    inputs from the environment; the egress names stay gated as shipped."""
    tree = tmp_path / "tree"
    rels = ("packaging/host/firewall/amastan-egress-state-write", "scripts/integrations/check_mgmt_egress_subnet.py",
            "scripts/productization/amastan-test-env.sh")
    for rel in rels:
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, tree / rel)
    text = FW.read_text(encoding="utf-8")
    for var, name, fixed in (("RUNTIME_ENV", "AMASTAN_RUNTIME_ENV", "/etc/amastan/runtime.env"),
                             ("SETUP_DONE", "AMASTAN_SETUP_DONE", "/etc/amastan/setup.done"),
                             ("STATE_DIR", "AMASTAN_HOST_FIREWALL_STATE_DIR", "/run/amastan"),
                             ("LAB_MARKER", "AMASTAN_LAB_MARKER", "/etc/amastan/lab-appliance")):
        line = f"{var}=$(fw_test_gated_path {name} {fixed})"
        assert text.count(line) == 1, f"the firewall no longer has {line!r}: update this test"
        text = text.replace(line, f"{var}=${name}")
    copy = tree / "packaging/host/firewall/amastan-host-firewall.sh"
    copy.write_text(text, encoding="utf-8")
    copy.chmod(0o755)
    return copy


def test_without_the_marker_the_firewall_ignores_its_egress_test_paths(fw, tmp_path: Path) -> None:
    """Ruling W9-1 GATE-ROOT: without the marker the state file, the writer, the checker and the
    clock from the environment are ignored (named), and the fixed ones are used. Here the test
    checker would say "no overlap" and the test prior says "degraded since T0"; the fixed checker
    sees the overlap and the fixed state file holds no such prior."""
    if os.geteuid() == 0:
        pytest.fail("run as a normal user")
    if subprocess.run(["bash", "-c", 'source "$1" && amastan_prod_disposable_marker_valid', "bash", str(TEST_ENV_HELPER)]).returncode == 0:
        pytest.fail("this host has a valid disposable-VM marker: the without-marker case cannot verify here")
    used = tmp_path / "test-checker-used"
    checker = tmp_path / "checker.py"
    checker.write_text(f"open({str(used)!r}, 'w').close()\n", encoding="utf-8")
    writer = tmp_path / "writer"
    writer.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    writer.chmod(0o755)
    extra = {"AMASTAN_MGMT_EGRESS_CHECKER": str(checker), "AMASTAN_MGMT_EGRESS_STATE_WRITER": str(writer)}
    r = fw("linked", "render-egress-state", prior=_degraded_since(T0), now=T0 + 30, marker=False, extra_env=extra,
           script=_fw_copy_with_fixture_inputs(tmp_path), **OVERLAP)
    assert r.returncode == 0, r.stderr
    for name in ("AMASTAN_MGMT_EGRESS_STATE", "AMASTAN_MGMT_EGRESS_STATE_WRITER", "AMASTAN_MGMT_EGRESS_CHECKER",
                 "AMASTAN_HOST_FIREWALL_NOW"):
        assert f"{name} from the environment ignored" in r.stderr, (name, r.stderr[-1500:])
    assert not used.exists(), "the test checker ran without the marker"
    st = json.loads(r.stdout)
    assert st.get("reason") == OVERLAP_REASON, f"the fixed checker did not run: {st}"
    assert st.get("not_ready_since") != T0, f"the test prior or the test clock was used: {st}"


def test_with_the_marker_the_firewall_honours_its_egress_test_paths(fw, tmp_path: Path) -> None:
    used = tmp_path / "test-checker-used"
    checker = tmp_path / "checker.py"
    # Ruling W9-1 EGRESS-PIN: the checker also lists the container ranges (an empty list is
    # check_failed), so the test checker answers that call with one range.
    checker.write_text(f"import sys\nopen({str(used)!r}, 'w').close()\n"
                       "if '--container-ranges' in sys.argv:\n    print('172.31.4.0/28')\n", encoding="utf-8")
    r = fw("linked", "render-egress-state", prior=_degraded_since(T0), now=T0 + 30,
           extra_env={"AMASTAN_MGMT_EGRESS_CHECKER": str(checker)}, **OVERLAP)
    assert r.returncode == 0, r.stderr
    assert used.exists(), "under the marker the test checker is the one run"
    assert "from the environment ignored" not in r.stderr, r.stderr[-1500:]
    assert json.loads(r.stdout) == READY


# ---------- Ruling W9-1 EGRESS-PIN (b): the bridge never reaches the box or internal ranges ----------
# The W9-5 finding: the open egress only said "leave by the management NIC", so a destination on
# the box itself (delivered locally, never forwarded), a link-local one (169.254.169.254: routed to
# the gateway by the management NIC) or a container range was not refused by the network. The
# kernel behaviour needs root and a network namespace (test_host_firewall_rules.sh, CI); here the
# static check is the render: every refusal is there, and before anything that lets the bridge on.

CHECKER = ROOT / "scripts/integrations/check_mgmt_egress_subnet.py"


def _container_ranges() -> set[str]:
    """The container ranges from the checker's existing readers (not the new option under test):
    the fixed compose subnets, the pools the image pins, and the egress bridge itself."""
    sys.path.insert(0, str(CHECKER.parent))
    import check_mgmt_egress_subnet as chk

    fixed = {c for nets in chk.fixed_subnets_from_repo(ROOT).values() for c in nets}
    return fixed | set(chk.pinned_docker_pools(ROOT)) | {EGRESS_SUBNET}


def _bridge_rules(render: str, chain: str) -> list[str]:
    return [ln for ln in render.splitlines() if ln.startswith(f"-A {chain} ") and f"-i {BRIDGE} " in ln]


def test_the_checker_lists_the_container_ranges() -> None:
    proc = subprocess.run([sys.executable, "-I", str(CHECKER), "--container-ranges", "--subnet", EGRESS_SUBNET],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    got = set(proc.stdout.split())
    assert got == _container_ranges(), sorted(got ^ _container_ranges())
    assert {"172.17.0.0/16", "10.213.80.0/24", EGRESS_SUBNET} <= got


@pytest.mark.parametrize("plane,data", [("linked", FW_DATA_LINKED), ("isolated", FW_DATA_ISOLATED)])
def test_the_open_egress_refuses_the_box_link_local_loopback_and_container_ranges(fw, plane: str, data: str) -> None:
    r = fw(plane, "render")
    assert r.returncode == 0, r.stderr
    assert _snat_sources(r.stdout) == [FW_MGMT], "the egress is open in this render"
    fwd = _bridge_rules(r.stdout, "AMASTAN-FWD")
    want = [f"-A AMASTAN-FWD -i {BRIDGE} -d 127.0.0.0/8 -j DROP",
            f"-A AMASTAN-FWD -i {BRIDGE} -d 169.254.0.0/16 -j DROP",
            f"-A AMASTAN-FWD -i {BRIDGE} -m conntrack --ctorigdst {FW_MGMT} -j DROP",
            f"-A AMASTAN-FWD -i {BRIDGE} -m conntrack --ctorigdst {data} -j DROP"]
    want += [f"-A AMASTAN-FWD -i {BRIDGE} -d {c} -j DROP" for c in sorted(_container_ranges())]
    nic = f"-A AMASTAN-FWD -i {BRIDGE} ! -o ens3 -j DROP"
    assert nic in fwd, fwd
    for rule in want:
        assert rule in fwd, f"missing: {rule}"
        assert fwd.index(rule) < fwd.index(nic), f"after the NIC rule: {rule}"
    assert all(ln.endswith("-j DROP") for ln in fwd), f"a bridge rule that lets traffic on: {fwd}"
    # Only the established-reply RETURN of DOCKER-USER precedes the bridge rules.
    all_fwd = [ln for ln in r.stdout.splitlines() if ln.startswith("-A AMASTAN-FWD ")]
    first = all_fwd.index(fwd[0])
    assert all_fwd[:first] == ["-A AMASTAN-FWD -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"], all_fwd[:first]


@pytest.mark.parametrize("plane,args", [("linked", ()), ("isolated", ()), ("none", ("--boot",))])
def test_the_bridge_never_reaches_the_box_itself(fw, plane: str, args: tuple[str, ...]) -> None:
    """Locally delivered traffic (the box's management, data and Docker gateway addresses) is
    INPUT, not FORWARD: the bridge is dropped there, before any ACCEPT but loopback and replies."""
    r = fw(plane, "render", *args, setup_done=plane != "none")
    assert r.returncode == 0, r.stderr
    inp = [ln for ln in r.stdout.splitlines() if ln.startswith("-A AMASTAN-IN ")]
    drop = f"-A AMASTAN-IN -i {BRIDGE} -j DROP"
    assert drop in inp, inp
    before = inp[: inp.index(drop)]
    assert all("-j ACCEPT" not in ln or ln in ("-A AMASTAN-IN -i lo -j ACCEPT",
               "-A AMASTAN-IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT") for ln in before), before
    v6 = fw(plane, "render", "--ipv6", *args, setup_done=plane != "none")
    assert v6.returncode == 0, v6.stderr
    inp6 = [ln for ln in v6.stdout.splitlines() if ln.startswith("-A AMASTAN-IN ")]
    assert drop in inp6, "IPv6: the bridge's link-local addresses never reach the box either"


def test_container_ranges_that_cannot_be_listed_close_the_egress(fw, tmp_path: Path) -> None:
    """Fail closed: the overlap check passes, the range listing fails: no SNAT, the bridge dropped."""
    checker = tmp_path / "checker.py"
    checker.write_text("import sys\nraise SystemExit(2 if '--container-ranges' in sys.argv else 0)\n", encoding="utf-8")
    extra = {"AMASTAN_MGMT_EGRESS_CHECKER": str(checker)}
    r = fw("linked", "render", extra_env=extra)
    assert r.returncode == 0, r.stderr
    assert _snat_sources(r.stdout) == []
    assert f"-A AMASTAN-FWD -i {BRIDGE} -j DROP" in r.stdout.splitlines()
    st = fw("linked", "render-egress-state", extra_env=extra)
    assert json.loads(st.stdout).get("reason") == "check_failed", st.stdout


# ---------- R4 item 9: the release notes name the sign-in coupling ----------


# PUBLIC-COPY DOCS LEG r2: keyed on the private docs set (docs/release-notes/, never in the public
# copy), never on the notes file itself: docs/release-notes/ there and the notes gone is a FAIL.
HAVE_DOCS = (ROOT / "docs" / "release-notes").is_dir()


@pytest.mark.skipif(
    not HAVE_DOCS,
    reason="docs leg: public copy carries no private docs (docs/release-notes/); the CTO runs it on the private tree",
)
def test_the_release_notes_say_sign_in_pauses_when_the_management_egress_is_not_ready() -> None:
    """Review B P3 (accepted residual, W9-4): Keycloak's off-box traffic (company directory, identity
    provider) leaves by the management egress bridge. The staged notes must say that sign-in through
    the directory pauses when that path is closed, and that the local admin still signs in."""
    text = (ROOT / "docs/ops/release-notes-next.md").read_text(encoding="utf-8")
    m = re.search(r"(?ms)^## [^\n]*management address[^\n]*\n(.*?)(?=^## |\Z)", text)
    assert m, "no release-notes section about exports and sign-in leaving from the management address"
    body = m.group(1)
    assert re.search(r"(?i)directory sign-in[^.]*pauses", body), body
    assert re.search(r"(?i)local admin[^.]*still signs in", body), body
    assert "60 s" in body, "the notes say how long a failure is tolerated before the path closes"
    assert re.search(r"(?i)needs the host firewall", body), "R4e: management egress needs the host firewall"
