"""W9 UPDATE-COMPOSE for W9-4 ruling LITE: an update ships the company sign-in compose module.

Lite is frozen (ruling W9-4 LITE), so W9-4's Keycloak objects (the truststore in keycloak and
keycloak-init, the shared host check in keycloak-init) live in ``compose/modules/keycloak-broker.yml``,
which ``lib-modules.sh`` appends on every layout but the Lite pack (as W9-5's PagerDuty module). The
file is watched (under ``compose/``): it must be on the image allowlist and in ``UPDATE_CONFIG_PATHS``,
or an updated box runs an argv naming a file it does not have. The bundle guard itself is W9-5's
``test_the_bundle_guard_passes_on_this_tree``.
"""

from __future__ import annotations

from test_w9_5_update_config_paths import ROOT, _shipped  # noqa: E402
from test_w9_update_compose_set import _config_paths  # noqa: E402

MODULE = "compose/modules/keycloak-broker.yml"


def test_the_update_ships_the_company_sign_in_module() -> None:
    assert (ROOT / MODULE).is_file(), f"{MODULE} is missing"
    assert _shipped(MODULE), f"{MODULE} is not on the image allowlist"
    assert MODULE in set(_config_paths()), f"update bundle does not ship {MODULE} (W9 UPDATE-COMPOSE)"
