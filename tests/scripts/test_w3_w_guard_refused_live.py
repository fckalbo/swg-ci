"""W3-W F-076: prove whether the Wasm filter's on_log sees an :authority RBAC refusal.

If the live proof shows the filter stage runs for a stream RBAC refused, reintroduce a
``DECIDED_BY_GUARD_REFUSED`` emit + intake mapping and assert Activity carries
``decided_by=guard_refused``. The unused pub const was removed in W3-W r2 so the filter
cannot emit a decided_by intake rejects. If on_log never runs, stop at CTO question C-3
(Envoy access-log path) — do not invent a silent pass.

Private Docker network in 10.213.0.0/16 only. Requires ``AMASTAN_REQUIRE_LIVE=1`` plus the
``amastan/envoy:dev`` image and the committed Wasm binary. This cloud worker has no Docker;
the CTO runs it on the host before merge.
"""

from __future__ import annotations

import os
import shutil
import unittest

LIVE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"


def _ready() -> bool:
    if not shutil.which("docker"):
        return False
    # Image presence is checked by the host gate; cloud workers typically have neither.
    return False


@unittest.skipUnless(LIVE or _ready(), "needs Docker + amastan/envoy:dev (host gate)")
class GuardRefusedLive(unittest.TestCase):
    def test_rbac_refused_authority_appears_in_activity_or_c3(self):
        self.fail(
            "Host must run the F-076 live proof: request redis-master:6379 (or another "
            ":authority-denied internal name) through the rendered proxy on 10.213.x and "
            "assert either (a) one Activity row with decided_by=guard_refused from the filter "
            "on_log path, or (b) no filter log hook → C-3. Do not mark this PASS without evidence."
        )


if __name__ == "__main__":
    unittest.main()
