"""W9-3: ``monitoring/integrations/nagios/check_amastan.py`` exit codes, on fixtures (no network).

0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN. The check makes one request per route, never retries,
refuses ``http://`` without ``--insecure-http-lab``, and has no way to skip certificate checks.
The token below is a fixture string, not a credential.
"""

from __future__ import annotations

import importlib.util
import io
import json
import re
import socket
import ssl
import urllib.error
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
CHECK = REPO / "monitoring" / "integrations" / "nagios" / "check_amastan.py"
URL = "https://mgmt.example.test:8443"
FIXTURE_TOKEN = "amst_" + "f" * 40


def _load() -> ModuleType:
    assert CHECK.is_file(), f"missing {CHECK.relative_to(REPO)}"
    spec = importlib.util.spec_from_file_location("w9_3_check_amastan", CHECK)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _row(cid: str, status: str = "healthy", group: str | None = None) -> dict[str, Any]:
    row: dict[str, Any] = {"id": cid, "name": cid.replace("_", " ").title(), "status": status}
    if group:
        row["group"] = group
    return row


def _health(*rows: dict[str, Any], **extra: Any) -> dict[str, Any]:
    base = [
        _row("haproxy"),
        _row("proxy"),
        _row("redis"),
        _row("mongodb"),
        _row("grafana", group="ops"),
        _row("clamav", "not_configured", group="sensor"),
        _row("milvus", "not_in_edition"),
    ]
    by_id = {r["id"]: r for r in base}
    for r in rows:
        by_id[r["id"]] = r
    body = {"checked_at": "2026-12-22T10:00:00+00:00", "edge_ready": True, "components": list(by_id.values())}
    body.update(extra)
    return body


class _Resp:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._buf = io.BytesIO(body)
        self.status = status

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_Resp":
        return self

    def __exit__(self, *_a: Any) -> None:
        return None


class _Opener:
    """Answers by path; an answer is bytes, a dict (JSON) or an exception to raise."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.calls: list[tuple[str, dict[str, str], float]] = []

    def open(self, req: Any, timeout: float | None = None) -> _Resp:
        url = req.full_url
        self.calls.append((url, dict(req.header_items()), timeout))
        path = "/" + url.split("/", 3)[3]
        ans = self.answers[path]
        if isinstance(ans, BaseException):
            raise ans
        if isinstance(ans, dict):
            ans = json.dumps(ans).encode()
        return _Resp(ans)


HEALTH = "/api/dashboard/system-health"
ALERTS = "/admin/notifications"


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(URL + HEALTH, code, "x", {}, io.BytesIO(b'{"detail":"x"}'))


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    token_file = tmp_path / "token"
    token_file.write_text(FIXTURE_TOKEN + "\n", encoding="utf-8")
    token_file.chmod(0o600)
    monkeypatch.delenv("AMASTAN_TOKEN", raising=False)

    def _run(answers: dict[str, Any], *extra: str, url: str = URL) -> tuple[int, str, str, _Opener]:
        mod = _load()
        opener = _Opener(answers)
        monkeypatch.setattr(mod, "_build_opener", lambda ctx: opener)
        code = mod.main(["--url", url, "--token-file", str(token_file), *extra])
        out, err = capsys.readouterr()
        return code, out, err, opener

    return _run


def test_healthy_answer_is_ok(run) -> None:
    code, out, _err, opener = run({HEALTH: _health()})
    assert code == 0, out
    assert out.startswith("AMASTAN OK")
    assert len(opener.calls) == 1
    url, headers, timeout = opener.calls[0]
    assert url == URL + HEALTH
    assert headers.get("Authorization") == "Bearer " + FIXTURE_TOKEN
    assert timeout == 30
    assert FIXTURE_TOKEN not in out


@pytest.mark.parametrize(
    "row",
    [
        _row("clamav", "unhealthy", group="sensor"),
        _row("grafana", "unhealthy", group="ops"),
        _row("keycloak", "starting"),
        _row("internet", "unknown", group="core"),
    ],
    ids=["optional-sensor-down", "ops-tool-down", "starting", "unknown"],
)
def test_one_warning_component_is_warning(run, row: dict[str, Any]) -> None:
    code, out, _err, _o = run({HEALTH: _health(row)})
    assert code == 1, out
    assert out.startswith("AMASTAN WARNING")
    assert row["name"] in out


@pytest.mark.parametrize(
    "row",
    [_row("mongodb", "unhealthy"), _row("proxy", "proxy_down"), _row("internet", "unhealthy", group="core")],
    ids=["store-down", "proxy-down", "core-group-down"],
)
def test_critical_component_is_critical(run, row: dict[str, Any]) -> None:
    code, out, _err, _o = run({HEALTH: _health(row, _row("clamav", "unhealthy", group="sensor"))})
    assert code == 2, out
    assert out.startswith("AMASTAN CRITICAL")
    assert row["name"] in out


def test_edge_not_ready_is_critical(run) -> None:
    code, out, _err, _o = run({HEALTH: _health(edge_ready=False)})
    assert code == 2, out


def test_stale_copy_is_at_least_warning(run) -> None:
    code, out, _err, _o = run({HEALTH: _health(stale_since="2026-12-22T09:55:00+00:00")})
    assert code == 1, out
    assert "stale" in out.lower()


@pytest.mark.parametrize("status", [401, 403, 500, 502, 503])
def test_http_refusal_or_server_error_is_critical(run, status: int) -> None:
    code, out, _err, opener = run({HEALTH: _http_error(status)})
    assert code == 2, out
    assert "health API not answering" in out
    assert str(status) in out
    assert len(opener.calls) == 1


def test_connection_refused_is_critical(run) -> None:
    code, out, _err, _o = run({HEALTH: urllib.error.URLError(ConnectionRefusedError(111, "refused"))})
    assert code == 2, out
    assert "health API not answering" in out


def test_certificate_not_verified_is_critical(run) -> None:
    err = urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))
    code, out, _err, _o = run({HEALTH: err})
    assert code == 2, out
    assert "certificate" in out.lower()


@pytest.mark.parametrize("body", [b"<html>not json</html>", b"[1, 2]", b'{"edge_ready": true}', b""])
def test_unreadable_json_is_unknown(run, body: bytes) -> None:
    code, out, _err, _o = run({HEALTH: body})
    assert code == 3, out
    assert out.startswith("AMASTAN UNKNOWN")


@pytest.mark.parametrize(
    "exc",
    [socket.timeout("timed out"), TimeoutError("timed out"), urllib.error.URLError(socket.timeout("timed out"))],
    ids=["socket.timeout", "TimeoutError", "URLError(timeout)"],
)
def test_timeout_is_unknown_and_not_retried(run, exc: BaseException) -> None:
    code, out, _err, opener = run({HEALTH: exc}, "--timeout", "7")
    assert code == 3, out
    assert "timed out" in out.lower()
    assert len(opener.calls) == 1
    assert opener.calls[0][2] == 7


def test_plain_http_is_refused_without_the_lab_flag(run) -> None:
    code, out, _err, opener = run({HEALTH: _health()}, url="http://mgmt.example.test:8080")
    assert code == 3, out
    assert "--insecure-http-lab" in out
    assert opener.calls == []


def test_plain_http_with_the_lab_flag_warns(run) -> None:
    code, out, err, opener = run({HEALTH: _health()}, "--insecure-http-lab", url="http://mgmt.example.test:8080")
    assert code == 0, out
    assert "plain HTTP" in err
    assert "plain HTTP" in out
    assert len(opener.calls) == 1


def test_token_is_never_a_command_line_option(run) -> None:
    mod = _load()
    code = mod.main(["--url", URL, "--token", FIXTURE_TOKEN])
    assert code == 3


def test_no_token_is_unknown(run, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    mod = _load()
    monkeypatch.setattr(mod, "_build_opener", lambda ctx: pytest.fail("must not connect without a token"))
    code = mod.main(["--url", URL])
    out = capsys.readouterr().out
    assert code == 3, out
    assert "token" in out.lower()


def test_no_skip_verify_anywhere_in_the_check() -> None:
    """R3: no switch, flag or code path that turns certificate checks off."""
    mod = _load()
    src = CHECK.read_text(encoding="utf-8")
    for forbidden in ("CERT_NONE", "_create_unverified_context", "check_hostname = False", "verify=False"):
        assert forbidden not in src, forbidden
    flags = set(re.findall(r"""add_argument\(\s*["'](--[a-z-]+)""", src))
    assert flags == {"--url", "--token-file", "--ca-file", "--timeout", "--with-alerts", "--insecure-http-lab"}, flags
    ctx = mod.build_ssl_context(None)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_missing_ca_file_is_unknown(run, tmp_path: Path) -> None:
    code, out, _err, opener = run({HEALTH: _health()}, "--ca-file", str(tmp_path / "nope.pem"))
    assert code == 3, out
    assert opener.calls == []


def _alerts(*rows: dict[str, Any], reachable: bool = True) -> dict[str, Any]:
    return {"alertmanager": {"reachable": reachable, "firing_count": len(rows), "alerts": list(rows)}}


def test_with_alerts_critical_alert_is_critical(run) -> None:
    alert = {"name": "SidecarDown", "severity": "critical", "state": "active"}
    code, out, _err, opener = run({HEALTH: _health(), ALERTS: _alerts(alert)}, "--with-alerts")
    assert code == 2, out
    assert "SidecarDown" in out
    assert [c[0] for c in opener.calls] == [URL + HEALTH, URL + ALERTS]


def test_with_alerts_warning_alert_is_warning(run) -> None:
    alert = {"name": "HostMemoryHigh", "severity": "warning", "state": "active"}
    code, out, _err, _o = run({HEALTH: _health(), ALERTS: _alerts(alert)}, "--with-alerts")
    assert code == 1, out
    assert "HostMemoryHigh" in out


def test_with_alerts_unreadable_alert_state_is_unknown(run) -> None:
    code, out, _err, _o = run({HEALTH: _health(), ALERTS: _alerts(reachable=False)}, "--with-alerts")
    assert code == 3, out
    assert "Alertmanager" in out


def test_critical_outranks_unknown(run) -> None:
    code, out, _err, _o = run(
        {HEALTH: _health(_row("mongodb", "unhealthy")), ALERTS: _alerts(reachable=False)}, "--with-alerts"
    )
    assert code == 2, out
