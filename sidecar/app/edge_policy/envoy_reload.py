"""Envoy policy reload hook after edge policy snapshot changes (intentionally a no-op)."""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


async def trigger_envoy_policy_reload(
    *,
    listener_name: str | None = None,
) -> None:
    """Do nothing to Envoy. This function must never make an Envoy admin request.

    Envoy has no per-listener drain: its admin drain endpoint ignores any listener
    name. A graceful drain closes EVERY listener once the drain time (600 s by
    default) has passed and never rebinds them, while ``/ready`` keeps answering
    LIVE. So a drain after an allow or block list change stops the whole data
    plane about 10 minutes later and nothing turns red.

    A drain also reloads nothing. Policy reaches the live filter through its own
    periodic HTTP bundle fetch from the sidecar (every 5 s). Rewriting
    ``listeners.yaml`` is an LDS update and is reserved for structural Wasm
    config changes (W2-PF20); see ``wasm_envoy_patch.apply_wasm_plugin_envoy_patch``.

    History: commit 85461837 made this a no-op for exactly this reason; commit
    c748dd37 restored the draining body by mistake. Do not restore it.

    The name and signature are kept so existing callers keep working.
    """
    logger.info("Envoy policy reload: no Envoy admin call is made (policy arrives via the Wasm bundle fetch)")
