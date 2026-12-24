"""W9-3 review ruling R1 (grok @5115b2ca, CTO 2026-12-22).

1. Management HTTPS is required (ADMIN_UI_SCHEME=https, compose/admin-ui-https.yml; an older or lab
   install may still serve HTTP :8080; Setup writes https, see test_w9_texts_names_readmes.py).
   Never the data :8443 (DataPlaneGuard answers 404). No HTTP in the
   Zabbix template. A refused connection makes check_amastan print that hint.
2. Wording: "active alerts through the appliance's Alertmanager view (GET /admin/notifications)",
   never "bell" (the bell is another route).
3. The state-only rule is documented: an inhibited alert counts only by its state.
4. check_amastan refuses a token file readable by group or others (exit 3).
5. An info-level alert is OK (0) and is listed in the output.

The token below is a fixture string, not a credential.
"""

from __future__ import annotations

import importlib.util
import io
import json
import urllib.error
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
CHECK = REPO / "monitoring" / "integrations" / "nagios" / "check_amastan.py"
DESIGN = REPO / "docs" / "design" / "w9-3-zabbix.md"
ZBX_README = REPO / "monitoring" / "integrations" / "zabbix" / "README.md"
NAGIOS_README = REPO / "monitoring" / "integrations" / "nagios" / "README.md"
TEMPLATES = [REPO / "monitoring" / "integrations" / "zabbix" / f"amastan-template-{v}.yaml" for v in ("6.0", "7.0")]
# PUBLIC-COPY DOCS LEG r2 (CTO 2026-12-22), same key as tests/pilot/test_swg_agent_msi_rollback.sh:
# the design-note leg is keyed on the private docs set (docs/release-notes/, never in the public
# copy), never on the design file itself: docs/release-notes/ there and the note gone is a FAIL.
# The monitoring/ READMEs are public and are checked everywhere.
HAVE_DOCS = (REPO / "docs" / "release-notes").is_dir()
DESIGN_LEG = pytest.param(
    DESIGN,
    marks=pytest.mark.skipif(
        not HAVE_DOCS,
        reason="docs leg: public copy carries no private docs (docs/release-notes/); the CTO runs it on the private tree",
    ),
)
DOCS = [DESIGN_LEG, ZBX_README, NAGIOS_README]
URL = "https://mgmt.example.test:8443"
FIXTURE_TOKEN = "amst_" + "e" * 40
HEALTH = "/api/dashboard/system-health"
ALERTS = "/admin/notifications"
STATE_ONLY = "an inhibited alert counts only by its state"


def _text(path: Path) -> str:
    assert path.is_file(), f"missing {path.relative_to(REPO)}"
    return path.read_text(encoding="utf-8")


@pytest.mark.parametrize("path", DOCS, ids=lambda p: p.name if p.name != "README.md" else p.parent.name)
def test_docs_require_management_https_and_refuse_data_8443(path: Path) -> None:
    text = _text(path)
    # W9 texts round 2: "Community" dropped (the docs said a Community box defaults to HTTP; Setup writes https).
    for needle in ("ADMIN_UI_SCHEME=https", "compose/admin-ui-https.yml", ":8080", "DataPlaneGuard"):
        assert needle in text, f"{path.name}: {needle!r} missing"
    assert "data `:8443`" in text or "data :8443" in text, f"{path.name}: no warning against the data :8443"


@pytest.mark.parametrize("path", DOCS + TEMPLATES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_no_bell_wording(path: Path) -> None:
    assert "bell" not in _text(path).lower(), f"{path.name} still says 'bell'"


@pytest.mark.parametrize("path", DOCS, ids=lambda p: p.name if p.name != "README.md" else p.parent.name)
def test_docs_name_the_alertmanager_view_and_the_state_only_rule(path: Path) -> None:
    text = " ".join(_text(path).split())
    assert "active alerts through the appliance's Alertmanager view (GET /admin/notifications)" in text, path.name
    assert STATE_ONLY in text, path.name


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
def test_template_has_no_plain_http_url(path: Path) -> None:
    text = _text(path)
    assert "http://" not in text
    assert "url: https://{$AMASTAN_MGMT_HOST}:{$AMASTAN_MGMT_PORT}/" in text


# --- check_amastan.py --------------------------------------------------------------------------


def _load() -> ModuleType:
    assert CHECK.is_file(), f"missing {CHECK.relative_to(REPO)}"
    spec = importlib.util.spec_from_file_location("w9_3_check_amastan_r1", CHECK)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class _Resp:
    def __init__(self, body: bytes) -> None:
        self._buf = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_Resp":
        return self

    def __exit__(self, *_a: Any) -> None:
        return None


class _Opener:
    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def open(self, req: Any, timeout: float | None = None) -> _Resp:
        self.calls.append(req.full_url)
        ans = self.answers["/" + req.full_url.split("/", 3)[3]]
        if isinstance(ans, BaseException):
            raise ans
        return _Resp(json.dumps(ans).encode())


def _health() -> dict[str, Any]:
    return {"edge_ready": True, "components": [{"id": "redis", "name": "Redis", "status": "healthy"}]}


@pytest.fixture
def token_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.delenv("AMASTAN_TOKEN", raising=False)
    path = tmp_path / "token"
    path.write_text(FIXTURE_TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], token_file: Path, answers: dict[str, Any], *extra: str):
    mod = _load()
    opener = _Opener(answers)
    monkeypatch.setattr(mod, "_build_opener", lambda ctx: opener)
    code = mod.main(["--url", URL, "--token-file", str(token_file), *extra])
    return code, capsys.readouterr().out, opener


def test_refused_connection_prints_the_management_https_hint(monkeypatch, capsys, token_file) -> None:
    refused = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
    code, out, _o = _run(monkeypatch, capsys, token_file, {HEALTH: refused})
    assert code == 2, out
    assert "ADMIN_UI_SCHEME=https" in out
    assert "management" in out and "data :8443" in out


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660])
def test_token_file_readable_by_group_or_others_is_refused(monkeypatch, capsys, token_file, mode: int) -> None:
    token_file.chmod(mode)
    mod = _load()
    monkeypatch.setattr(mod, "_build_opener", lambda ctx: pytest.fail("must not connect with an exposed token file"))
    code = mod.main(["--url", URL, "--token-file", str(token_file)])
    out = capsys.readouterr().out
    assert code == 3, out
    assert "group or others" in out
    assert FIXTURE_TOKEN not in out


def test_token_file_0400_is_accepted(monkeypatch, capsys, token_file) -> None:
    token_file.chmod(0o400)
    code, out, _o = _run(monkeypatch, capsys, token_file, {HEALTH: _health()})
    assert code == 0, out


def test_info_alert_is_ok_and_listed(monkeypatch, capsys, token_file) -> None:
    am = {"alertmanager": {"reachable": True, "alerts": [{"name": "SomeInfoRule", "severity": "info", "state": "active"}]}}
    code, out, _o = _run(monkeypatch, capsys, token_file, {HEALTH: _health(), ALERTS: am}, "--with-alerts")
    assert code == 0, out
    assert out.startswith("AMASTAN OK")
    assert "SomeInfoRule" in out


# --- review 2 (grok @817c1810, P4s) -------------------------------------------------------------

HINT_WHEN = "on a refused connection and on HTTP 404"


def test_http_404_prints_the_management_https_hint(monkeypatch, capsys, token_file) -> None:
    not_found = urllib.error.HTTPError(URL + HEALTH, 404, "Not Found", {}, io.BytesIO(b'{"detail":"Not Found"}'))
    code, out, opener = _run(monkeypatch, capsys, token_file, {HEALTH: not_found})
    assert code == 2, out
    assert "HTTP 404" in out
    assert "ADMIN_UI_SCHEME=https" in out
    assert "data :8443" in out
    assert len(opener.calls) == 1


def test_nagios_readme_says_when_the_hint_prints() -> None:
    text = " ".join(_text(NAGIOS_README).split())
    assert HINT_WHEN in text
