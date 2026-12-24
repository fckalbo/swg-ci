"""W9-4 round 2 (CTO Q1 = path (a), and ruling W9-4 R2): the host agent stages the requested provider
for the privileged apply (``amastan-priv keycloak-broker-apply <file>``) and for the Test
(``amastan-priv keycloak-broker-test <file>``). Both run keycloak-init; the sidecar never fetches the
provider and never holds an identity-provider role.

Failing first on 1b04b56e: no ``swg_host_agent.broker_ops`` and no routes yet.
Design: docs/design/w9-4-idp-broker.md §3.4, §7, threat model T12, T14, T24.

Pinned: the request (it carries the client secret) is a 0600 file in a 0700 staging directory; the
helper gets only the verb and the file path (never the secret in argv); the file is deleted on
success and on failure; the result never carries the secret, even when the helper echoes it; a
missing helper is a plain failure, not an exception.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

SECRET = "w94-not-a-real-client-secret-7Qx2"
REQUEST = {
    "revision": 3,
    "alias": "corp",
    "present": True,
    "enabled": False,
    "settings": {
        "alias": "corp",
        "display_name": "Corp sign-in",
        "issuer": "https://203.0.113.10/realms/corp",
        "authorization_url": "https://203.0.113.10/realms/corp/protocol/openid-connect/auth",
        "token_url": "https://203.0.113.10/realms/corp/protocol/openid-connect/token",
        "jwks_url": "https://203.0.113.10/realms/corp/protocol/openid-connect/certs",
        "client_id": "amastan-console",
        "client_secret": SECRET,
    },
}


def _ops():
    from swg_host_agent import broker_ops

    return broker_ops


def _fake_priv(tmp_path: Path, *, ok: bool) -> tuple[Path, Path]:
    log = tmp_path / "log"
    log.mkdir()
    script = tmp_path / "priv"
    body = [
        "#!/bin/sh",
        f'printf "%s\\n" "$@" > "{log}/argv"',
        f'stat -c %a "$2" > "{log}/mode"',
        f'cp "$2" "{log}/seen.json"',
    ]
    if ok:
        body.append('echo \'{"state": "applied", "revision": 3, "detail": ""}\'')
        body.append("exit 0")
    else:
        body.append(f'echo "HTTP 400 from Keycloak: clientSecret={SECRET}" >&2')
        body.append("exit 1")
    script.write_text("\n".join(body) + "\n", encoding="utf-8")
    script.chmod(0o755)
    return script, log


def test_apply_stages_a_private_file_and_passes_only_its_path(tmp_path: Path, monkeypatch) -> None:
    ops = _ops()
    script, log = _fake_priv(tmp_path, ok=True)
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    staging = tmp_path / "keycloak-broker"
    out = ops.run_broker_apply(REQUEST, staging_dir=staging)

    argv = (log / "argv").read_text().split("\n")
    assert argv[0] == "keycloak-broker-apply"
    staged = Path(argv[1])
    assert staged.parent == staging
    assert SECRET not in "\n".join(argv)
    assert (log / "mode").read_text().strip() == "600"
    assert json.loads((log / "seen.json").read_text())["settings"]["client_secret"] == SECRET
    assert stat.S_IMODE(os.stat(staging).st_mode) == 0o700
    assert list(staging.iterdir()) == [], "the request file must be deleted after the run"
    assert out["state"] == "applied" and out["revision"] == 3
    assert SECRET not in json.dumps(out)


def test_failure_is_plain_redacted_and_the_file_is_still_deleted(tmp_path: Path, monkeypatch) -> None:
    ops = _ops()
    script, _log = _fake_priv(tmp_path, ok=False)
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    staging = tmp_path / "keycloak-broker"
    out = ops.run_broker_apply(REQUEST, staging_dir=staging)
    assert out["state"] == "failed"
    assert out["revision"] == 3
    assert SECRET not in json.dumps(out)
    assert list(staging.iterdir()) == []


def test_missing_helper_is_a_plain_failure(tmp_path: Path, monkeypatch) -> None:
    ops = _ops()
    monkeypatch.setattr(ops, "_PRIV_BIN", str(tmp_path / "no-such-priv"))
    staging = tmp_path / "keycloak-broker"
    out = ops.run_broker_apply(REQUEST, staging_dir=staging)
    assert out["state"] == "failed"
    assert out["detail"]
    assert list(staging.iterdir()) == []


@pytest.mark.parametrize("bad", [{"revision": "3"}, {"alias": "../etc"}, {"settings": "x"}])
def test_malformed_request_is_refused_before_anything_is_written(tmp_path: Path, monkeypatch, bad) -> None:
    ops = _ops()
    script, log = _fake_priv(tmp_path, ok=True)
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    staging = tmp_path / "keycloak-broker"
    with pytest.raises(ValueError):
        ops.run_broker_apply({**REQUEST, **bad}, staging_dir=staging)
    assert not (log / "argv").exists()


@pytest.mark.parametrize("path", ["/v1/priv/keycloak-broker-apply", "/v1/priv/keycloak-broker-test"])
def test_routes_are_registered(path) -> None:
    from swg_host_agent.app import app

    paths = {(getattr(r, "path", ""), tuple(sorted(getattr(r, "methods", []) or []))) for r in app.routes}
    assert (path, ("POST",)) in paths


# --- The Test (ruling W9-4 R2): same staging, its own verb, and no secret at all ---

TEST_REQUEST = {k: v for k, v in REQUEST.items() if k != "settings"} | {
    "settings": {k: v for k, v in REQUEST["settings"].items() if k != "client_secret"}
}


def _fake_priv_test(tmp_path: Path, stdout: str) -> tuple[Path, Path]:
    log = tmp_path / "log"
    log.mkdir()
    script = tmp_path / "priv"
    script.write_text(
        "\n".join(
            [
                "#!/bin/sh",
                f'printf "%s\\n" "$@" > "{log}/argv"',
                f'stat -c %a "$2" > "{log}/mode"',
                f'cp "$2" "{log}/seen.json"',
                f"echo '{stdout}'",
                "exit 0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script, log


def test_test_stages_a_private_file_under_its_own_verb(tmp_path: Path, monkeypatch) -> None:
    ops = _ops()
    script, log = _fake_priv_test(tmp_path, '{"state": "tested", "ok": true, "revision": 3, "detail": ""}')
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    staging = tmp_path / "keycloak-broker"
    out = ops.run_broker_test(TEST_REQUEST, staging_dir=staging)
    argv = (log / "argv").read_text().split("\n")
    assert argv[0] == "keycloak-broker-test"
    assert Path(argv[1]).parent == staging and Path(argv[1]).name == "test-3.json"
    assert (log / "mode").read_text().strip() == "600"
    assert "client_secret" not in (log / "seen.json").read_text()
    assert list(staging.iterdir()) == []
    assert out == {"state": "tested", "ok": True, "revision": 3, "detail": ""}


def test_test_result_failure_is_passed_on_plainly(tmp_path: Path, monkeypatch) -> None:
    ops = _ops()
    script, _log = _fake_priv_test(
        tmp_path, '{"state": "failed", "ok": false, "revision": 3, "detail": "issuer does not match"}'
    )
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    out = ops.run_broker_test(TEST_REQUEST, staging_dir=tmp_path / "keycloak-broker")
    assert out["state"] == "failed" and out["ok"] is False and out["detail"] == "issuer does not match"


def test_test_request_with_a_secret_is_refused(tmp_path: Path, monkeypatch) -> None:
    """The Test needs no secret, so a request carrying one is a bug: refused before any file exists."""
    ops = _ops()
    script, log = _fake_priv_test(tmp_path, "{}")
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    staging = tmp_path / "keycloak-broker"
    with pytest.raises(ValueError):
        ops.run_broker_test(REQUEST, staging_dir=staging)
    assert not (log / "argv").exists()


def test_apply_file_is_named_after_the_revision(tmp_path: Path, monkeypatch) -> None:
    ops = _ops()
    script, log = _fake_priv(tmp_path, ok=True)
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    ops.run_broker_apply(REQUEST, staging_dir=tmp_path / "keycloak-broker")
    assert Path((log / "argv").read_text().split("\n")[1]).name == "req-3.json"


# --- Management egress state for the Directory row (W9-4 §7.2; W9-1e writes the file) ---


@pytest.mark.parametrize(
    "content,ready,reason",
    [
        (None, None, "not written"),
        ("not json", None, "cannot be read"),
        ('{"state": "ready", "src": "198.51.100.20"}', True, ""),
        ('{"state": "degraded", "not_ready_since": 1}', True, ""),
        ('{"state": "not_ready", "reason": "subnet_collision:customer_lan:172.31.4.0/28"}', False, "subnet_collision"),
        ('{"state": "not_ready", "reason": "management_plane_closed"}', False, "management network is closed"),
        ('{"state": "something-else"}', None, "cannot be read"),
    ],
)
def test_mgmt_egress_state_is_read_only_and_never_guesses_ready(tmp_path: Path, content, ready, reason) -> None:
    """Only W9-1e's ``not_ready`` is "not ready"; ``degraded`` still sends (60 s debounce); a missing or
    unreadable file is unknown, so the sidecar gives the firewall sentence, never green."""
    ops = _ops()
    path = tmp_path / "mgmt-egress.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    out = ops.read_mgmt_egress_state(path)
    assert out["ready"] is ready
    assert reason in out["reason"]


def test_mgmt_egress_route_is_a_get() -> None:
    from swg_host_agent.app import app

    paths = {(getattr(r, "path", ""), tuple(sorted(getattr(r, "methods", []) or []))) for r in app.routes}
    assert ("/v1/net/mgmt-egress", ("GET",)) in paths


# --- Ruling R3c item 4: a symlinked staging directory is refused (Lstat, as the Go agent does) ---


@pytest.mark.parametrize("run,req", [("run_broker_apply", REQUEST), ("run_broker_test", TEST_REQUEST)])
def test_symlinked_staging_directory_is_refused(tmp_path: Path, monkeypatch, run, req) -> None:
    ops = _ops()
    script, log = _fake_priv(tmp_path, ok=True)
    monkeypatch.setattr(ops, "_PRIV_BIN", str(script))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o755)
    staging = tmp_path / "keycloak-broker"
    staging.symlink_to(elsewhere)
    with pytest.raises(OSError, match="not a real directory"):
        getattr(ops, run)(req, staging_dir=staging)
    assert list(elsewhere.iterdir()) == [], "nothing is written through the link"
    assert stat.S_IMODE(os.stat(elsewhere).st_mode) == 0o755, "the link target is not chmodded"
    assert not (log / "argv").exists()


def test_symlinked_staging_directory_is_a_plain_500(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient

    from swg_host_agent import app as app_mod

    ops = _ops()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    staging = tmp_path / "keycloak-broker"
    staging.symlink_to(elsewhere)
    monkeypatch.setattr(ops, "STAGING_DIR", staging)
    monkeypatch.setattr(app_mod, "_mutation_guard", lambda: None)
    r = TestClient(app_mod.app).post("/v1/priv/keycloak-broker-apply", json=REQUEST)
    assert r.status_code == 500
    assert r.json()["detail"] == "cannot stage the broker request"
    assert SECRET not in r.text
