"""Effective module states for Admin UI and 409 module_off."""

from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import Depends, HTTPException

from ..licensing.entitlements import effective_enabled_features
from ..licensing.manager import LicenseManager
from .registry_loader import (
    current_layout,
    current_pack,
    enabled_ids_from_env,
    load_pack_defaults,
    load_registry,
    registry_available,
)

_LEGACY_AI_ALIASES = frozenset({"ai"})

logger = logging.getLogger(__name__)

# API contract: module missing → 409 module_off. Licence gaps show as state not_licensed in
# effective-config but pass the module gate; routes may return 402 from require_feature.

# S8 deploy loop: runtime env the sidecar actually receives (not only deploy-time .env flags).
_S8_FF_FLAGS: dict[str, str] = {
    "dns": "FF_DNS_BLOCKING_ENABLED",
    "ztna": "FF_ZTNA_ENABLED",
    "soar": "FF_SOAR_INBOUND",
}


def _env_truthy(raw: object) -> bool:
    if isinstance(raw, str):
        return raw.strip().lower() in ("1", "true", "yes", "on")
    return bool(raw)


def _s8_runtime_on(mod_id: str) -> bool:
    from .. import config

    if mod_id == "mail":
        if (os.getenv("MAIL_ENGINE_URL") or "").strip():
            return True
        # The external email-link emitter (Email links page) is the other half of the mail module.
        raw = os.getenv("FF_EMAIL_LINK_EMITTER")
        if raw is None:
            raw = getattr(config, "FF_EMAIL_LINK_EMITTER", False)
        return _env_truthy(raw)
    flag = _S8_FF_FLAGS.get(mod_id)
    if not flag:
        return False
    raw = os.getenv(flag)
    if raw is None and hasattr(config, flag):
        raw = getattr(config, flag)
    return _env_truthy(raw)


def _pack_default_enabled(mod_id: str, pack: str) -> bool | None:
    spec = (load_pack_defaults().get(pack) or {}).get(mod_id)
    if spec is None:
        return None
    if isinstance(spec, bool):
        return spec
    return str(spec).strip().lower() in ("on", "true", "yes", "1")


def _default_enabled(mod_id: str, spec: dict[str, Any], layout: str) -> bool:
    if mod_id == "core":
        return True
    pack = current_pack()
    if layout == "lite" and pack:
        packed = _pack_default_enabled(mod_id, pack)
        if packed is not None:
            return packed
    defaults = spec.get("default") or {}
    raw = defaults.get(layout, "off")
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in ("on", "true", "yes", "1")


def _runtime_enabled(mod_id: str, spec: dict[str, Any], layout: str) -> bool:
    explicit = enabled_ids_from_env()
    if explicit is not None:
        return mod_id == "core" or mod_id in explicit
    on = _default_enabled(mod_id, spec, layout)
    if mod_id == "mail" or mod_id in _S8_FF_FLAGS:
        on = on or _s8_runtime_on(mod_id)
    return on


def module_enabled(mod_id: str) -> bool:
    if not registry_available():
        return True
    if mod_id in _LEGACY_AI_ALIASES:
        return module_enabled("ai-edge") or module_enabled("ai-heavy")
    registry = load_registry()
    spec = registry.get(mod_id) or {}
    if mod_id == "core":
        return True
    return _runtime_enabled(mod_id, spec, current_layout())


def _licence_allows(spec: dict[str, Any], enabled_features: set[str]) -> bool:
    need = (spec.get("licence") or "").strip()
    if not need:
        return True
    return need in enabled_features


def module_states(
    *,
    enabled_features: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    registry = load_registry()
    if not registry:
        return {
            "_registry": {
                "state": "registry_missing",
                "reason": "config/modules/registry.yaml not readable",
                "pack_needed": None,
                "ram_mib": 0,
            }
        }

    layout = current_layout()
    if enabled_features is None:
        enabled_features = set()

    out: dict[str, dict[str, Any]] = {}
    for mod_id, spec in sorted(registry.items()):
        spec = spec or {}
        runtime_on = _runtime_enabled(mod_id, spec, layout)
        default_on = _default_enabled(mod_id, spec, layout)
        pack_needed = spec.get("pack_needed")
        ram_mib = int(spec.get("ram_mib") or 0)

        if mod_id == "core":
            out[mod_id] = {
                "state": "on",
                "reason": "core",
                "pack_needed": pack_needed,
                "ram_mib": ram_mib,
            }
            continue

        if not runtime_on:
            if not default_on:
                state = "not_in_layout"
                reason = f"default_off_{layout}"
            else:
                state = "off"
                reason = "operator_or_deploy_off"
        elif spec.get("preview"):
            state = "preview"
            reason = "preview_module"
        elif not _licence_allows(spec, enabled_features):
            state = "not_licensed"
            reason = f"licence_{spec.get('licence')}"
        else:
            state = "on"
            reason = "enabled"

        out[mod_id] = {
            "state": state,
            "reason": reason,
            "pack_needed": pack_needed,
            "ram_mib": ram_mib,
        }
    return out


async def _own_monitoring_overlay(modules: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """W9-6 F1: ``obs_full`` is ``off_by_choice`` once "Use my monitoring" is on and every service of
    the set is confirmed absent (CTO RULING W9-6 PROBE HONESTY: refused or NXDOMAIN, from a fresh
    cached probe; never a timeout). Otherwise it stays ``on`` with why: still running (not applied),
    not answering, or not verified (stale or never-filled cache). Never waits on a probe. Returns the
    probe age for the response (None while the switch is off). ``module_enabled`` is unchanged."""
    meta = modules.get("obs_full")
    if not meta or meta.get("state") not in ("on", "preview"):
        return None
    from ..own_monitoring import monitoring_view

    view = await monitoring_view()
    if view is None:
        return None
    probe = {"probe_age_s": view["probe_age_s"], "stale": view["stale"], "ttl_s": view["ttl_s"]}
    views = view["views"]
    meta["own_monitoring"] = {"views": dict(views), **probe}
    if views and all(v == "off_by_choice" for v in views.values()):
        meta["state"] = "off_by_choice"
        meta["reason"] = "own_monitoring"
        return probe
    running = [name for name, v in views.items() if v == "running"]
    not_answering = [name for name, v in views.items() if v == "not_answering"]
    if running:
        meta["reason"] = "own_monitoring_not_applied"
        meta["still_running"] = running
    elif not_answering:
        meta["reason"] = "own_monitoring_not_answering"
        meta["not_answering"] = not_answering
    else:
        meta["reason"] = "own_monitoring_not_verified"
    return probe


async def effective_modules_snapshot() -> dict[str, Any]:
    layout = current_layout()
    if not registry_available():
        return {
            "layout": layout,
            "modules": module_states(),
            "registry_state": "registry_missing",
        }

    mgr = LicenseManager()
    ctx = await mgr.get_context()
    features = effective_enabled_features(ctx)
    modules = module_states(enabled_features=features)
    probe = await _own_monitoring_overlay(modules)
    return {
        "layout": layout,
        "modules": modules,
        "registry_state": "ok",
        # W9-6: the probe result's age while "Use my monitoring" is on (None otherwise).
        "own_monitoring_probe": probe,
    }


def require_module(module_id: str):
    """FastAPI dependency: 409 module_off when module is not on or preview."""

    async def _dep():
        if not registry_available():
            return
        if module_enabled(module_id):
            return

        mgr = LicenseManager()
        ctx = await mgr.get_context()
        states = module_states(enabled_features=effective_enabled_features(ctx))
        meta = states.get(module_id) or {"state": "off", "reason": "unknown"}
        raise HTTPException(
            status_code=409,
            detail={
                "code": "module_off",
                "module": module_id,
                "state": meta.get("state", "off"),
                "reason": meta.get("reason"),
            },
        )

    return Depends(_dep)
