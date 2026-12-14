"""When the edge-policy snapshot gets a new version (W2-PF12, proof attempt 4 item 25).

The Wasm filter keys its cached verdicts on the snapshot version (it re-keys within its 5 s bundle refresh). A
new version therefore ends every cached verdict, block or allow, on every worker.

Before: a new version only when the snapshot content changed. A block added and removed before the debounced
rebuild read the lists (R28 does exactly that: about 3 s apart) left the content and the version as they were,
and the block the sidecar answered meanwhile stayed cached for the filter's TTL (60 s on Lite).

Now also when the policy generation moved (``swg:policy_generation``, W2-C: bumped by every list and override
change), whatever the content. A generation that cannot be read decides nothing (content only, as before).

No import beyond the standard library: the live test's fake sidecar loads this file as it is.
"""

from __future__ import annotations

from typing import Any


def publish_new_version(previous: dict[str, Any], content_hash: str, generation: int | None) -> bool:
    """True when the build must publish a new snapshot version."""
    if not previous.get("ready"):
        return True
    if previous.get("content_hash") != content_hash:
        return True
    return generation is not None and previous.get("policy_generation") != generation
