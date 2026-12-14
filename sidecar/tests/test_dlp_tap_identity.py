"""W3-S1 F-156: DLP tap routes accept only the filter's envoy-wasm service identity."""

from __future__ import annotations

import inspect

from sidecar.app import auth as auth_mod
from sidecar.app import dlp_tap_routes as tap_routes


def test_dlp_tap_routes_depend_on_envoy_wasm_identity() -> None:
    for name in ("dlp_tap_enqueue", "dlp_tap_chunk"):
        fn = getattr(tap_routes, name)
        src = inspect.getsource(fn)
        assert "require_envoy_wasm_identity" in src, (
            f"{name} must use require_envoy_wasm_identity, not any classify token"
        )
        assert "get_current_identity" not in src, (
            f"{name} must not accept arbitrary classify identities via get_current_identity"
        )
        # Dependency wiring on the FastAPI route
        deps = getattr(fn, "dependant", None) or getattr(fn, "__dependants__", None)
        # Also check the Depends default in signature annotations / defaults
        sig = inspect.signature(fn)
        identity_param = sig.parameters.get("identity")
        assert identity_param is not None
        default = identity_param.default
        dep_call = getattr(default, "dependency", None)
        assert dep_call is auth_mod.require_envoy_wasm_identity, (
            f"{name} identity dependency is {dep_call!r}, expected require_envoy_wasm_identity"
        )
