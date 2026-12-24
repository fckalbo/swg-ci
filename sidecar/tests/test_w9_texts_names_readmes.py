"""W9 texts round 2 (ledger RULING (CTO) BOOK ANSWERS (g) and (h); B-260/B-261): the pack docs say
what the code does.

1. The Zabbix and Nagios READMEs and the check script's hint state the console scheme that Setup
   really writes. Setup writes ``ADMIN_UI_SCHEME=https`` on every install
   (``appliance-cli/internal/setup/fullapply.go``: the ``applianceAdminUIScheme`` constant, written to
   the stack ``.env`` and to ``runtime.env``), so no pack doc may say an install "defaults to plain
   HTTP". The place they send an HTTP box to (System > Settings > Remote access, card "Admin UI
   HTTPS", button "Use HTTPS") must exist in the console.
2. The metrics pack README describes push as it is set up today: no console page; the routes
   ``sidecar/app/metrics_push.py`` declares, for a superadmin in a console session (API tokens are
   refused). It never says "in the console".

Static reads only: nothing is started and no network is used.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parents[2]
FULLAPPLY = REPO / "appliance-cli" / "internal" / "setup" / "fullapply.go"
RUNTIME_ENV_LIB = REPO / "scripts" / "appliance" / "lib-runtime-env.sh"
ZBX_README = REPO / "monitoring" / "integrations" / "zabbix" / "README.md"
NAGIOS_README = REPO / "monitoring" / "integrations" / "nagios" / "README.md"
CHECK = REPO / "monitoring" / "integrations" / "nagios" / "check_amastan.py"
PACK_README = REPO / "monitoring" / "integrations" / "README.md"
GENERATOR = REPO / "scripts" / "integrations" / "gen_metrics_packs.py"
METRICS_PUSH = REPO / "sidecar" / "app" / "metrics_push.py"
SYSTEM_ROUTES = REPO / "admin-ui" / "src" / "app" / "routes" / "system.jsx"
SETTINGS_HUB = REPO / "admin-ui" / "src" / "features" / "system" / "settings" / "SettingsHubPage.jsx"
REMOTE_PANEL = REPO / "admin-ui" / "src" / "features" / "system" / "settings" / "RemoteAccessPanel.jsx"
EN_SYSTEM = REPO / "admin-ui" / "src" / "i18n" / "locales" / "en-US" / "system.json"

WRONG_DEFAULT = re.compile(r"defaults? to (?:plain )?HTTP", re.I)


def _text(path: Path) -> str:
    assert path.is_file(), f"missing {path.relative_to(REPO)}"
    return path.read_text(encoding="utf-8")


def _flat(path: Path) -> str:
    return " ".join(_text(path).split())


def _load(path: Path, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _setup_scheme() -> str:
    """The scheme a Setup apply writes, read from the Go source (not assumed)."""
    src = _text(FULLAPPLY)
    m = re.search(r'^const applianceAdminUIScheme = "([a-z]+)"$', src, re.M)
    assert m, "fullapply.go: applianceAdminUIScheme constant not found"
    assert 'generated["ADMIN_UI_SCHEME"] = applianceAdminUIScheme' in src, "Setup no longer writes it to the stack .env"
    assert '"ADMIN_UI_SCHEME=" + applianceAdminUIScheme' in src, "Setup no longer writes it to runtime.env"
    return m.group(1)


# --- 1. the default scheme the docs state matches what Setup writes ----------------------------


def test_setup_writes_https() -> None:
    assert _setup_scheme() == "https"
    # The deploy scripts' greenfield value is https too (a saved http on an older install is kept).
    lib = _text(RUNTIME_ENV_LIB)
    assert 'value="${AMASTAN_ADMIN_UI_SCHEME_DEFAULT:-https}"' in lib
    assert "Never overwrite a saved http" in lib


DOCS = [ZBX_README, NAGIOS_README]


@pytest.mark.parametrize("path", DOCS, ids=lambda p: p.parent.name)
def test_pack_readme_states_the_scheme_setup_writes(path: Path) -> None:
    text = _flat(path)
    scheme = _setup_scheme()
    assert not WRONG_DEFAULT.search(text), f"{path.parent.name}: says an install defaults to HTTP; Setup writes {scheme}"
    assert f"Setup writes `ADMIN_UI_SCHEME={_setup_scheme()}` on every install" in text, path.parent.name
    assert 'System > Settings > Remote access, card "Admin UI HTTPS", button "Use HTTPS"' in text, path.parent.name


def test_check_script_hint_states_the_scheme_setup_writes() -> None:
    mod = _load(CHECK, "w9_texts_check_amastan")
    hint = mod.MGMT_HTTPS_HINT
    assert not WRONG_DEFAULT.search(hint), hint
    assert f"Setup writes ADMIN_UI_SCHEME={_setup_scheme()}" in hint
    assert "System > Settings > Remote access" in hint
    assert "data :8443" in hint


def test_the_page_the_docs_name_exists() -> None:
    """System > Settings > Remote access, card "Admin UI HTTPS", button "Use HTTPS"."""
    assert 'path="/settings/remote-access"' in _text(SYSTEM_ROUTES)
    assert 'to="/settings/remote-access"' in _text(SETTINGS_HUB)
    en = json.loads(_text(EN_SYSTEM))
    assert en["settingsHub"]["title"] == "Settings"
    assert en["settingsHub"]["remoteTitle"] == "Remote access"
    assert en["settingsRemote"]["httpsCardTitle"] == "Admin UI HTTPS"
    assert en["settingsRemote"]["httpsApply"] == "Use HTTPS"
    panel = _text(REMOTE_PANEL)
    assert "t('settingsRemote.httpsCardTitle')" in panel and "t('settingsRemote.httpsApply')" in panel


# --- 2. the metrics README describes push as it is set up today --------------------------------


def _push_routes() -> list[tuple[str, str]]:
    src = _text(METRICS_PUSH)
    return re.findall(r'^@router\.(get|put|post|delete)\("([^"]+)"\)', src, re.M)


def test_push_routes_are_superadmin_and_session_only() -> None:
    src = _text(METRICS_PUSH)
    routes = _push_routes()
    assert routes == [
        ("get", "/admin/metrics-export/push"),
        ("put", "/admin/metrics-export/push"),
        ("post", "/admin/metrics-export/destinations"),
        ("delete", "/admin/metrics-export/destinations/{name}"),
    ]
    assert src.count('Depends(require_role("superadmin"))') == len(routes)
    assert src.count("_gate(principal)") == len(routes)
    assert "require_interactive_session(principal)" in src


def test_metrics_readme_describes_push_without_a_console_page() -> None:
    gen = _load(GENERATOR, "w9_texts_gen_metrics_packs")
    raw = gen.pack_readme_text(REPO)
    assert _text(PACK_README) == raw, "run python scripts/integrations/gen_metrics_packs.py"
    text = " ".join(raw.split())
    push = text.split("## Push:", 1)[1].split("## ", 1)[0]
    assert "in the console" not in push, "push has no console page"
    assert "There is no console page for push yet." in push
    for method, path in _push_routes():
        assert f"`{method.upper()} {path}`" in push, f"{method.upper()} {path} missing"
    assert "superadmin" in push
    assert "console session" in push and "API tokens" in push and "403" in push
    for field in ("name", "url", "profile", "ca_pem", "token"):
        assert f"`{field}`" in push, field
    assert "`operations`" in push and "`blocks_incidents`" in push
    assert "`https://` only" in push
