"""W9-4 (ruling W9-4 R2, finding W9-4-EGRESS-UNOWNED): Keycloak's calls to the customer's identity
provider, and the Test that keycloak-init runs, leave from the management address.

Design: docs/design/w9-4-idp-broker.md §7, threat model T16.

W9-1e owns the management egress bridge (``mgmt-egress``: bridge ``amastan-mgmt0``, no masquerade,
host SNAT to SWG_MGMT_IP only) and extends its member list to {siem-exporter, keycloak,
keycloak-init}. This file is W9-4's side of that requirement, from the real render of each layout
with SSO on (``--profile sso``, as lib-community-compose.sh and lib-modules.sh add it):

- keycloak and keycloak-init are on ``mgmt-egress`` and it holds their default route
  (``gw_priority`` above every other network they are on);
- keycloak-init still reaches Keycloak on ``keycloak-internal``;
- Keycloak's published port stays on loopback (never 0.0.0.0);
- no sidecar joins ``mgmt-egress`` (W9-1 Q10): the sidecar never fetches the provider.

Fails until W9-1e lands (no ``mgmt-egress`` on this branch). W9-4 merges after W9-1e.
Ruling R2d adds: keycloak-init mounts the shared host check, and keycloak and keycloak-init share one
read-only truststore (Q4); those are W9-4's own compose lines and fail until W9-4's code lands.
Compose is rendered with ``docker compose config`` (render only: no container starts).

Ruling W9-4 Q2 (CTO, after the rebase onto W9-1): W9-1 R4g makes ``mgmt-egress`` membership the
overlay ``compose/overlays/mgmt-egress.yml``. No stored or builder argv carries it; only the live start
paths append it, last, after their host-firewall check. So the render appends it the same way
(W9-1's ``_render(..., egress=True)`` in test_w9_1e_export_egress_layouts.py). Assertions unchanged.

Ruling W9-4 LITE (CTO, after the rebase onto W9-5): Lite is frozen ("freeze it, don't remove"), so
W9-4 adds nothing to a Lite render. The truststore (keycloak and keycloak-init) and the shared host
check (keycloak-init) live in ``compose/modules/keycloak-broker.yml``, which ``lib-modules.sh`` appends
on every layout but the Lite pack (the same rule as W9-5's PagerDuty module). The R2d checks therefore
run on the Community pack, Business (lab ``standard``), Company (lab ``ha``) and the lab Lite layout
with the Community pack, and the two Lite renders (the Lite pack and lab ``--layout lite``) must carry
none of the four objects. W9-5's LITE-PIN (test_w9_5_pagerduty_compose.py) passes unchanged.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

EGRESS_NET = "mgmt-egress"
OVERLAY = "compose/overlays/mgmt-egress.yml"
BRIDGE = "amastan-mgmt0"
MEMBERS = ("keycloak", "keycloak-init")
LAYOUTS = ["community-lite", "community", "ha"]
# Ruling W9-4 LITE: the broker's compose objects are on every layout but the Lite pack.
NOT_LITE = ["community", "standard", "ha", "lab-lite-community"]
LITE = ["community-lite", "lab-lite"]
MODULE = "compose/modules/keycloak-broker.yml"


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

    env = build_compose_test_env()
    env["SWG_SSO_ENABLED"] = "1"
    return env


@pytest.fixture(scope="module")
def argvs(compose_env) -> dict[str, list[str]]:
    """The argv each layout really stores (no overlay), SSO on."""
    from compose_config_test import appliance_pack_argv, deploy_print_compose_argv, pack_sku_mem_limits

    def lab(layout: str, pack: str | None = None) -> list[str]:
        argv = deploy_print_compose_argv(layout=layout, pack=pack)
        if "sso" not in [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--profile"]:
            argv = [*argv, "--profile", "sso"]  # lib-modules.sh adds it when SSO is on
        return argv

    return {
        "community-lite": appliance_pack_argv("lite", {**compose_env, **pack_sku_mem_limits("lite")}),
        "community": appliance_pack_argv("community", {**compose_env, **pack_sku_mem_limits("community")}),
        "ha": lab("ha"),
        "standard": lab("standard"),
        "lab-lite": lab("lite", "lite"),
        "lab-lite-community": lab("lite", "community"),
    }


@pytest.fixture(scope="module")
def rendered(compose_env, argvs) -> dict[str, dict[str, Any]]:
    from compose_config_test import (
        appliance_pack_argv,
        compose_argv_with_env_file,
        deploy_print_compose_argv,
        pack_sku_mem_limits,
        run_compose_config,
    )

    out: dict[str, dict[str, Any]] = {}
    tail = ["-f", OVERLAY]  # Ruling W9-4 Q2: as the live start paths append it (W9-1 R4g)
    for layout in LAYOUTS:
        if layout in ("community-lite", "community"):
            pack = "lite" if layout == "community-lite" else "community"
            assert "--profile sso" in " ".join(appliance_pack_argv(pack, compose_env)), (
                f"{layout}: SSO on must add --profile sso"
            )
            # merged_pack_config's inputs (the pack's SKU memory limits), plus the overlay last.
            child = {**compose_env, **pack_sku_mem_limits(pack)}
            argv = appliance_pack_argv(pack, child)
            assert OVERLAY not in argv, f"{layout}: the setup argv must never carry the overlay: {argv}"
            out[layout] = run_compose_config([*compose_argv_with_env_file(argv), *tail], child)
        else:
            argv = deploy_print_compose_argv(layout="ha")
            assert OVERLAY not in argv, f"{layout}: --print-compose must never carry the overlay: {argv}"
            if "sso" not in [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--profile"]:
                argv = [*argv, "--profile", "sso"]  # lib-modules.sh adds it when SSO is on
            out[layout] = run_compose_config([*compose_argv_with_env_file(argv), *tail], compose_env)
    for layout in ("standard", "lab-lite", "lab-lite-community"):
        argv = argvs[layout]
        assert OVERLAY not in argv, f"{layout}: --print-compose must never carry the overlay: {argv}"
        out[layout] = run_compose_config([*compose_argv_with_env_file(argv), *tail], compose_env)
    return out


@pytest.mark.parametrize("layout", LAYOUTS)
def test_keycloak_and_keycloak_init_leave_by_the_management_egress(rendered, layout) -> None:
    cfg = rendered[layout]
    services: dict[str, Any] = cfg["services"]
    for name in MEMBERS:
        assert name in services, f"{layout}: {name} missing from the SSO render"
        nets = _nets_of(services[name])
        assert EGRESS_NET in nets, f"{layout}: {name} networks {sorted(nets)} (W9-1e member list)"
        prio = {n: int(v.get("gw_priority") or 0) for n, v in nets.items()}
        others = [p for n, p in prio.items() if n != EGRESS_NET]
        assert prio[EGRESS_NET] > max(others, default=-1), f"{layout}: {name} default route is not {EGRESS_NET}: {prio}"

    assert "keycloak-internal" in _nets_of(services["keycloak-init"]), f"{layout}: keycloak-init must still reach Keycloak"

    net = (cfg.get("networks") or {}).get(EGRESS_NET) or {}
    opts = net.get("driver_opts") or {}
    assert opts.get("com.docker.network.bridge.name") == BRIDGE, f"{layout}: {opts}"
    assert str(opts.get("com.docker.network.bridge.enable_ip_masquerade")).lower() == "false", f"{layout}: {opts}"


@pytest.mark.parametrize("layout", LAYOUTS)
def test_no_sidecar_on_the_management_egress_and_keycloak_port_stays_on_loopback(rendered, layout) -> None:
    """Guards that hold today and must keep holding once W9-1e lands."""
    services: dict[str, Any] = rendered[layout]["services"]
    for name, svc in services.items():
        if name.startswith("sidecar"):
            assert EGRESS_NET not in _nets_of(svc), f"{layout}: {name} must never join {EGRESS_NET} (W9-1 Q10)"
    for port in services["keycloak"].get("ports") or []:
        host_ip = port.get("host_ip") if isinstance(port, dict) else None
        assert host_ip and host_ip not in ("0.0.0.0", "::"), f"{layout}: Keycloak published on {host_ip!r}"


# --- Ruling R2d: shared host check and the Keycloak truststore (Q4), on every layout ---------------

TRUSTSTORE = "/opt/amastan/truststore"


def _binds(svc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for v in svc.get("volumes") or []:
        if isinstance(v, dict) and v.get("type") == "bind":
            out[str(v.get("target"))] = v
    return out


@pytest.mark.parametrize("layout", NOT_LITE)
def test_keycloak_init_runs_the_shared_host_check(rendered, layout) -> None:
    """keycloak-init imports the same numeric-host refusal as the sidecar (one file, read-only)."""
    binds = _binds(rendered[layout]["services"]["keycloak-init"])
    shared = binds.get("/scripts/broker_host.py")
    assert shared, f"{layout}: keycloak-init binds {sorted(binds)}"
    assert str(shared.get("source", "")).endswith("sidecar/app/identity/broker_host.py"), shared
    assert shared.get("read_only") is True, shared


@pytest.mark.parametrize("layout", NOT_LITE)
def test_keycloak_and_the_test_share_one_truststore(rendered, layout) -> None:
    """Q4 / review A P3: the Test (keycloak-init) trusts exactly what Keycloak trusts at sign-in."""
    services = rendered[layout]["services"]
    kc_bind = _binds(services["keycloak"]).get(TRUSTSTORE)
    init_bind = _binds(services["keycloak-init"]).get(TRUSTSTORE)
    assert kc_bind and init_bind, f"{layout}: truststore not mounted in both"
    assert kc_bind.get("source") == init_bind.get("source"), (kc_bind, init_bind)
    assert kc_bind.get("read_only") is True and init_bind.get("read_only") is True
    env = services["keycloak"].get("environment") or {}
    if isinstance(env, list):
        env = dict(e.split("=", 1) for e in env if "=" in e)
    assert env.get("KC_TRUSTSTORE_PATHS") == TRUSTSTORE, env.get("KC_TRUSTSTORE_PATHS")


# --- Ruling W9-4 LITE: Lite is frozen, the broker's objects are on every other layout -------------


@pytest.mark.parametrize("layout", LITE)
def test_lite_renders_carry_none_of_the_broker_objects(rendered, layout) -> None:
    services = rendered[layout]["services"]
    assert "keycloak" in services and "keycloak-init" in services, f"{layout}: the SSO render has no Keycloak"
    for name, svc in services.items():
        binds = _binds(svc)
        assert TRUSTSTORE not in binds and "/scripts/broker_host.py" not in binds, f"{layout}: {name} {sorted(binds)}"
        sources = [str(v.get("source", "")) for v in binds.values()]
        assert not [x for x in sources if "keycloak-truststore" in x or x.endswith("broker_host.py")], (layout, name, sources)
        env = svc.get("environment") or {}
        if isinstance(env, list):
            env = dict(e.split("=", 1) for e in env if "=" in e)
        assert "KC_TRUSTSTORE_PATHS" not in env, f"{layout}: {name} has KC_TRUSTSTORE_PATHS"


@pytest.mark.parametrize("layout", NOT_LITE + LITE)
def test_the_broker_module_is_in_every_argv_but_the_lite_packs(argvs, layout) -> None:
    files = [argvs[layout][i + 1] for i, a in enumerate(argvs[layout][:-1]) if a == "-f"]
    if layout in LITE:
        assert MODULE not in files, f"{layout}: Lite is frozen, {MODULE} must not be in {files}"
        assert "compose/packs/lite-pack.yml" in files, f"{layout}: not the Lite pack: {files}"
    else:
        assert files.count(MODULE) == 1, f"{layout}: {MODULE} must be in the argv once: {files}"
        assert "compose/packs/lite-pack.yml" not in files, f"{layout}: {files}"
