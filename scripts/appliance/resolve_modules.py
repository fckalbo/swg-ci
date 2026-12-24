#!/usr/bin/env python3
"""Resolve effective modules for a layout (doc 24 §B). Used by deploy-appliance.sh."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore[assignment]


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_registry(path: Path) -> dict:
    if yaml is None:
        raise SystemExit("ERROR: PyYAML required (pip install pyyaml)")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return raw.get("modules") or {}


def load_pack_defaults(path: Path) -> dict[str, dict[str, str]]:
    if yaml is None:
        return {}
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    pd = raw.get("pack_defaults") or {}
    out: dict[str, dict[str, str]] = {}
    for pack_id, mods in pd.items():
        if isinstance(mods, dict):
            out[str(pack_id)] = {str(k): str(v) for k, v in mods.items()}
    return out


def _truthy(v: str | None) -> bool:
    return (v or "").strip().lower() in ("1", "true", "yes", "on")


def _read_operator_modules(path: Path) -> set[str] | None:
    if not path.is_file():
        return None
    if yaml is None:
        return None
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    enabled = data.get("enabled")
    if isinstance(enabled, list):
        return {str(x).strip() for x in enabled if str(x).strip()}
    return None


def _services_needed(enabled: dict[str, bool], meta: dict[str, dict], registry: dict) -> set[str]:
    needed: set[str] = set()
    for mod_id, on in enabled.items():
        if not on or mod_id == "core":
            continue
        spec = registry.get(mod_id) or {}
        needed.update(meta.get(mod_id, {}).get("services") or [])
        needed.update(spec.get("depends_on") or [])
    return needed


def prune_services(
    enabled: dict[str, bool],
    meta: dict[str, dict],
    registry: dict,
) -> list[str]:
    needed = _services_needed(enabled, meta, registry)
    stop: list[str] = []
    for mod_id, on in enabled.items():
        if on or mod_id == "core":
            continue
        for svc in meta.get(mod_id, {}).get("services") or []:
            if svc not in needed:
                stop.append(svc)
    return sorted(set(stop))


# W9-6 "Use my monitoring" (docs/design/w9-6-use-my-monitoring.md): one switch turns this module
# off on every layout. It must never hold these services (founder D9: Prometheus stays on; the
# W8 Trends, the alert rules and Health read it).
OWN_MONITORING_MODULE = "obs_full"
OWN_MONITORING_KEY = "SWG_OWN_MONITORING"
NEVER_SWITCHABLE = frozenset({"prometheus_ha", "alertmanager"})
OWN_MONITORING_NOTHING = (
    "use my monitoring: Nothing to switch off on this edition: Grafana, Loki, Promtail, Tempo, "
    "otel-collector and cAdvisor do not run here. Prometheus and alerts stay on."
)


def _trim_value(raw: str) -> str:
    v = raw.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        v = v[1:-1]
    return v


def _dotenv_value(path: Path, key: str) -> str | None:
    """The stack .env read like lib-sso-enabled.sh: last line wins, comments skipped, blanks
    around key and value ignored, one pair of surrounding quotes removed. None when absent."""
    if not path.is_file():
        return None
    found: str | None = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() == key:
            found = _trim_value(v)
    return found


def read_own_monitoring(stack_env: Path) -> tuple[bool, str]:
    """(on, source). The process environment wins over the stack .env; only exactly "1" is on."""
    if OWN_MONITORING_KEY in os.environ:
        return _trim_value(os.environ.get(OWN_MONITORING_KEY) or "") == "1", "env"
    value = _dotenv_value(stack_env, OWN_MONITORING_KEY)
    if value is None:
        return False, "default"
    return value == "1", "stack_env"


# Ruling W9-6 Q3: exit 3 (not 2) so the agents can tell this refusal from any other resolver error.
OWN_MONITORING_CONFLICT_EXIT = 3


def own_monitoring_conflict(
    explicit: set[str] | None, operator: set[str] | None, operator_path: Path
) -> str | None:
    """The refusal when the switch is on and the operator's own list names obs_full, else None.

    ``--modules`` wins over the operator file (as in ``resolve``), so only the list in force is read.
    """
    if explicit is not None:
        if OWN_MONITORING_MODULE not in explicit:
            return None
        where = "--modules names obs_full"
        fix = (
            "remove obs_full from --modules (SWG_DEPLOY_MODULES, AMASTAN_COMMUNITY_MODULES "
            "or the saved SWG_MODULES_ENABLED)"
        )
    elif operator is not None and OWN_MONITORING_MODULE in operator:
        where, fix = f"{operator_path} enables obs_full", f"remove obs_full from {operator_path}"
    else:
        return None
    return (
        f"ERROR: use my monitoring: {OWN_MONITORING_KEY}=1 is on and {where}; both cannot be on. "
        f"To use your own monitoring, {fix}; to keep the appliance's, set {OWN_MONITORING_KEY}=0. "
        "Nothing was changed."
    )


def own_monitoring_guard(registry: dict) -> list[str]:
    """The switch's set; refuses (exit 2) a registry that would let it stop Prometheus."""
    spec = registry.get(OWN_MONITORING_MODULE) or {}
    services = [str(s) for s in (spec.get("services") or [])]
    bad = sorted(NEVER_SWITCHABLE & set(services))
    if bad:
        print(
            f"ERROR: module {OWN_MONITORING_MODULE!r} lists {', '.join(bad)}: the 'use my monitoring' "
            "switch must never stop Prometheus or Alertmanager",
            file=sys.stderr,
        )
        raise SystemExit(2)
    return sorted(services)


# Modules that exist only on the Community pack (layout lite). On the Lite pack they are forced
# off whatever the operator names: the Lite image does not ship their images, so adding their
# overlay or compose profile would make `up --pull never` fail the whole stack. Mirrors
# sidecar/app/ai_pack/gate.py (ai_guard_available: Community pack only).
COMMUNITY_PACK_ONLY = frozenset({"ai_guard"})


def _pack_default_on(pack_defaults: dict[str, dict[str, str]], pack: str, mod_id: str) -> bool | None:
    spec = pack_defaults.get(pack) or {}
    raw = spec.get(mod_id)
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in ("on", "true", "yes", "1")


def resolve(
    *,
    layout: str,
    pack: str | None,
    modules_csv: str | None,
    registry: dict,
    pack_defaults: dict[str, dict[str, str]],
    operator_choice: set[str] | None,
) -> tuple[dict[str, bool], dict[str, dict]]:
    """Return (enabled_by_id, meta_by_id)."""
    enabled: dict[str, bool] = {}
    meta: dict[str, dict] = {}

    explicit: set[str] | None = None
    if modules_csv is not None and modules_csv.strip():
        explicit = {p.strip() for p in modules_csv.split(",") if p.strip()}
        unknown = sorted(explicit - set(registry.keys()))
        if unknown:
            print(f"ERROR: unknown module id(s): {', '.join(unknown)}", file=sys.stderr)
            raise SystemExit(2)

    for mod_id, spec in registry.items():
        spec = spec or {}
        defaults = spec.get("default") or {}
        default_raw = defaults.get(layout, "off")
        if isinstance(default_raw, bool):
            default_on = default_raw
        else:
            default_on = str(default_raw).strip().lower() in ("on", "true", "yes", "1")
        reason = f"layout_default_{layout}"
        if mod_id == "core":
            default_on = True
        elif layout == "lite" and pack and explicit is None:
            packed = _pack_default_on(pack_defaults, pack, mod_id)
            if packed is not None:
                default_on = packed
                reason = f"pack_default_{pack}"

        if explicit is not None:
            on = mod_id == "core" or mod_id in explicit
            reason = "operator_cli" if on else "cli_off"
        elif operator_choice is not None:
            on = mod_id == "core" or mod_id in operator_choice
            reason = "operator_yaml" if on else "operator_off"
        else:
            on = default_on

        if on and layout == "lite" and pack != "community" and mod_id in COMMUNITY_PACK_ONLY:
            on = False
            reason = f"pack_{pack or 'lite'}_excluded"
            if explicit is not None and mod_id in explicit:
                print(
                    f"WARN: module {mod_id!r} is available only on the Community pack; "
                    f"left off for pack {pack or 'lite'!r}",
                    file=sys.stderr,
                )

        enabled[mod_id] = on
        meta[mod_id] = {
            "compose_profile": spec.get("compose_profile"),
            "services": spec.get("services") or [],
            "depends_on": spec.get("depends_on") or [],
            "flags_on": spec.get("flags_on") or {},
            "flags_off": spec.get("flags_off") or {},
            "preview": bool(spec.get("preview")),
            "licence": spec.get("licence"),
            "ram_mib": int(spec.get("ram_mib") or 0),
            "pack_needed": spec.get("pack_needed"),
            "reason": reason,
        }
    return enabled, meta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--layout", required=True, choices=("lite", "standard", "ha"))
    ap.add_argument("--modules", default="", help="Comma-separated module ids (overrides defaults)")
    ap.add_argument(
        "--registry",
        default="",
        help="Path to registry.yaml (default: config/modules/registry.yaml)",
    )
    ap.add_argument(
        "--operator-file",
        default="/etc/amastan/modules.yaml",
        help="Operator module choice (enabled: list)",
    )
    ap.add_argument(
        "--pack",
        default="",
        help="Free pack id (lite|community) when --layout lite; defaults to lite",
    )
    ap.add_argument(
        "--stack-env",
        default="",
        help="Stack .env holding SWG_OWN_MONITORING (default: the repository .env)",
    )
    ap.add_argument("--format", choices=("shell", "json"), default="shell")
    args = ap.parse_args()

    reg_path = Path(args.registry) if args.registry else _repo_root() / "config/modules/registry.yaml"
    if not reg_path.is_file():
        print(f"ERROR: registry missing: {reg_path}", file=sys.stderr)
        return 2

    registry = load_registry(reg_path)
    pack_defaults = load_pack_defaults(reg_path)
    pack = (args.pack or os.environ.get("SWG_PACK") or "").strip().lower()
    if args.layout == "lite" and not pack:
        pack = "lite"
    if pack and pack not in ("lite", "community"):
        print(f"ERROR: --pack must be lite|community (got {pack!r})", file=sys.stderr)
        return 2
    op_path = Path(os.environ.get("AMASTAN_MODULES_FILE", args.operator_file))
    operator = _read_operator_modules(op_path)
    modules_arg = args.modules or ""
    if modules_arg.strip().lower() == "none":
        modules_arg = "core"
    operator_named_modules = bool(modules_arg.strip())
    modules_csv = modules_arg.strip() if operator_named_modules else None
    explicit_set = (
        {p.strip() for p in modules_csv.split(",") if p.strip()} if modules_csv else set()
    )

    enabled, meta = resolve(
        layout=args.layout,
        pack=pack or None,
        modules_csv=modules_csv if operator_named_modules else None,
        registry=registry,
        pack_defaults=pack_defaults,
        operator_choice=operator,
    )

    # W9-6: the switch wins over the layout default. It stops the set only where this layout would
    # run it; elsewhere it says so (founder D9: same behaviour, honest words). It never overrides the
    # operator (ruling Q3): a module list naming obs_full with the switch on is refused.
    stack_env = Path(args.stack_env) if args.stack_env else _repo_root() / ".env"
    own_on, own_source = read_own_monitoring(stack_env)
    own_set = own_monitoring_guard(registry) if own_on else sorted(
        str(s) for s in ((registry.get(OWN_MONITORING_MODULE) or {}).get("services") or [])
    )
    would_run = bool(enabled.get(OWN_MONITORING_MODULE))
    own_stops = own_set if would_run else []
    if own_on and OWN_MONITORING_MODULE in enabled:
        named = explicit_set if operator_named_modules else None
        conflict = own_monitoring_conflict(named, operator, op_path)
        if conflict:
            print(conflict, file=sys.stderr)
            return OWN_MONITORING_CONFLICT_EXIT
        enabled[OWN_MONITORING_MODULE] = False
        meta[OWN_MONITORING_MODULE]["reason"] = "own_monitoring"
        if own_stops:
            print(
                f"==> use my monitoring is on: kept off {' '.join(own_stops)}; Prometheus and alerts stay on",
                file=sys.stderr,
            )
        else:
            print(OWN_MONITORING_NOTHING, file=sys.stderr)

    profiles: list[str] = []
    enabled_ids: list[str] = []
    for mod_id, on in enabled.items():
        if not on or mod_id == "core":
            continue
        enabled_ids.append(mod_id)
        prof = meta[mod_id].get("compose_profile")
        if prof:
            profiles.append(str(prof))

    # S8 feature loop still owns mail/dns/ztna/soar on default deploy — do not prune those.
    to_prune = prune_services(enabled, meta, registry) if operator_named_modules else []
    if own_on and own_stops:
        to_prune = sorted(set(to_prune) | set(own_stops))
    if NEVER_SWITCHABLE & set(to_prune):
        print(f"ERROR: refusing to prune {sorted(NEVER_SWITCHABLE & set(to_prune))}", file=sys.stderr)
        return 2

    payload = {
        "layout": args.layout,
        "pack": pack or None,
        "enabled": enabled,
        "meta": meta,
        "compose_profiles": sorted(set(profiles)),
        "prune_services": to_prune,
        "enabled_ids": enabled_ids,
        "operator_named_modules": operator_named_modules,
        "own_monitoring": {"on": own_on, "source": own_source, "stops": own_stops},
    }

    if operator_named_modules:
        env_enabled_ids = sorted(set(["core"] + enabled_ids))
    else:
        env_enabled_ids = enabled_ids
    payload["env_enabled_ids"] = env_enabled_ids

    if args.format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    print(f"AMASTAN_MODULES_LAYOUT={shlex.quote(args.layout)}")
    if pack:
        print(f"AMASTAN_MODULES_PACK={shlex.quote(pack)}")
    print(f"AMASTAN_MODULES_OPERATOR_NAMED={1 if operator_named_modules else 0}")
    # Always printed (0 or 1), so lib-modules.sh never reads an inherited value.
    print(f"AMASTAN_MODULES_OWN_MONITORING={1 if own_on else 0}")
    if operator_named_modules:
        print(f"AMASTAN_MODULES_ENABLED={shlex.quote(','.join(env_enabled_ids))}")
    for prof in sorted(set(profiles)):
        if prof.strip():
            print(f"AMASTAN_MODULE_PROFILES+=({shlex.quote(prof)})")
    if to_prune:
        print(f"AMASTAN_MODULES_PRUNE_SERVICES={shlex.quote(' '.join(to_prune))}")

    if operator_named_modules:
        for mod_id in sorted(explicit_set):
            if mod_id == "core" or mod_id not in enabled:
                continue
            m = meta[mod_id]
            for k, v in sorted(m["flags_on"].items()):
                print(f"export {k}={shlex.quote(str(v))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
