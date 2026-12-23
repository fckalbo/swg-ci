"""W9-2 ruling R2 items 4-6: metrics push on the Python host-agent (HA lab), design §4.6.

* ``PUT /v1/metrics/remote-write`` takes the desired state ``{enabled, destinations}`` from the sidecar.
  A destination carries ``ca_pem`` and ``token`` only when it is added; without them the agent keeps
  the files it has (and refuses a name it has no files for).
* Secret files: ``<name>.token`` and ``<name>.ca.pem`` under the secrets folder, mode 0600, owned by the
  image's ``nobody`` (uid/gid 65534, read from the pinned prom/prometheus image offline). The real
  path must stay under the folder: ``..`` and symlinks out are refused.
* Stop rule: push off or no destination stops ``metrics-push``; a change while running is a SIGHUP;
  nothing to run and nothing running does nothing.
* The PUT body is never logged.
"""

from __future__ import annotations

import logging
import secrets
import stat
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from swg_host_agent.app import app

AGENT_PATH = "/v1/metrics/remote-write"
TOKEN = "w9-2-canary-" + secrets.token_hex(16)
# A real self-signed test CA (EC P-256, 2026-2046; its key was never kept). R5 item 3: the agent parses it.
CA = """-----BEGIN CERTIFICATE-----
MIIBLzCB1qADAgECAgEBMAoGCCqGSM49BAMCMBcxFTATBgNVBAMMDHc5LTIgdGVz
dCBDQTAeFw0yNjAxMDEwMDAwMDBaFw00NjAxMDEwMDAwMDBaMBcxFTATBgNVBAMM
DHc5LTIgdGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNLZt+tDzop8
lCcV6gKi/rVsdYXvt+Nhjm5msuqFVUlJ6b0RreEkapvk643ua9N9So/9YUx7r9G3
t5iAxqRcxGqjEzARMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIg
cibBPYkj8MjGI3VDedNVEBV7wmxbvKtlxyWIFt0EtAcCIQDXRfRgKYplMCaWsPv4
8Vl5liL5eBtxXkzPtVpCl5m0WA==
-----END CERTIFICATE-----
"""
NOT_A_CERT = "-----BEGIN CERTIFICATE-----\nMIIBw9-2-test\n-----END CERTIFICATE-----\n"


@pytest.fixture
def ops(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from swg_host_agent import metrics_push_ops as m

    # R5 item 3: the tree does not exist; the agent creates it (as on a fresh HA host).
    base = tmp_path / "metrics-push"
    secrets_dir = base / "secrets" / "remote_write"
    monkeypatch.setattr(m, "SECRETS_DIR", secrets_dir)
    monkeypatch.setattr(m, "AGENT_CONFIG", base / "agent.yml")
    chowns: list[tuple[str, int, int]] = []
    monkeypatch.setattr(m.os, "chown", lambda p, u, g, **_k: chowns.append((str(p), u, g)))
    cmds: list[list[str]] = []
    state = {"running": False}
    monkeypatch.setattr(m, "_run", lambda cmd: cmds.append(list(cmd)))
    monkeypatch.setattr(m, "_running", lambda: state["running"])
    return m, secrets_dir, chowns, cmds, state


def _listing(folder: Path) -> list[Path]:
    """Files in a folder that may not exist yet (the agent creates it on the first write)."""
    return sorted(folder.iterdir()) if folder.is_dir() else []


def _dest(name: str = "corp-mimir", secrets_too: bool = True) -> dict:
    d = {"name": name, "url": f"https://{name}.example.test/api/v1/push", "profile": "operations"}
    if secrets_too:
        d.update(ca_pem=CA, token=TOKEN)
    return d


def test_nobody_is_the_image_uid() -> None:
    from swg_host_agent import metrics_push_ops as m

    # docker run --rm --network none --pull never --entrypoint id prom/prometheus@sha256:e4254400…
    # -> uid=65534(nobody) gid=65534(nobody) (W9-2 design §4.6, read 2026-12-22).
    assert (m.NOBODY_UID, m.NOBODY_GID) == (65534, 65534)


@pytest.mark.parametrize(
    "enabled,n,running,action",
    [
        (True, 1, False, "start"),
        (True, 2, True, "reload"),
        (True, 0, True, "stop"),
        (False, 1, True, "stop"),
        (False, 0, True, "stop"),
        (True, 0, False, "none"),
        (False, 1, False, "none"),
        (False, 0, False, "none"),
    ],
)
def test_push_action(enabled: bool, n: int, running: bool, action: str) -> None:
    from swg_host_agent import metrics_push_ops as m

    assert m.push_action(enabled=enabled, n_destinations=n, running=running) == action


def test_secret_files_are_0600_and_owned_by_nobody(ops) -> None:
    m, secrets_dir, chowns, _cmds, _state = ops
    m.apply({"enabled": False, "destinations": [_dest()]})
    tok, ca = secrets_dir / "corp-mimir.token", secrets_dir / "corp-mimir.ca.pem"
    assert tok.read_text() == TOKEN and ca.read_text() == CA
    for f in (tok, ca):
        assert stat.S_IMODE(f.stat().st_mode) == 0o600, oct(f.stat().st_mode)
        assert (str(f), 65534, 65534) in chowns, chowns


@pytest.mark.parametrize("name", ["../escape", "a/b", "..", "Corp", ""])
def test_refuses_a_name_out_of_the_folder(ops, name: str) -> None:
    m, secrets_dir, _chowns, cmds, _state = ops
    with pytest.raises(ValueError):
        m.apply({"enabled": True, "destinations": [_dest(name)]})
    assert not any(secrets_dir.parent.parent.rglob("*.token")) and cmds == []


def test_refuses_a_symlink_out_of_the_folder(ops, tmp_path: Path) -> None:
    m, secrets_dir, _chowns, cmds, _state = ops
    outside = tmp_path / "outside.txt"
    outside.write_text("keep")
    secrets_dir.mkdir(parents=True)
    (secrets_dir / "corp-mimir.token").symlink_to(outside)
    with pytest.raises(ValueError):
        m.apply({"enabled": True, "destinations": [_dest()]})
    assert outside.read_text() == "keep" and cmds == []


def test_refuses_a_destination_without_files(ops) -> None:
    m, _secrets_dir, _chowns, cmds, _state = ops
    with pytest.raises(ValueError):
        m.apply({"enabled": True, "destinations": [_dest(secrets_too=False)]})
    assert cmds == []


def test_stop_rule_and_file_removal(ops) -> None:
    m, secrets_dir, _chowns, cmds, state = ops
    m.apply({"enabled": True, "destinations": [_dest("corp-a"), _dest("corp-b")]})
    assert any("up" in c and "metrics-push" in c for c in cmds), cmds
    state["running"] = True

    cmds.clear()
    m.apply({"enabled": True, "destinations": [_dest("corp-a", secrets_too=False)]})
    assert not (secrets_dir / "corp-b.token").exists() and not (secrets_dir / "corp-b.ca.pem").exists()
    assert (secrets_dir / "corp-a.token").exists()
    assert any("HUP" in " ".join(c) for c in cmds) and not any("up" in c for c in cmds), cmds

    cmds.clear()
    out = m.apply({"enabled": True, "destinations": []})
    assert any("stop" in c and "metrics-push" in c for c in cmds), cmds
    assert out["state"] == "stopped" and not _listing(secrets_dir)

    state["running"] = True
    cmds.clear()
    m.apply({"enabled": False, "destinations": [_dest("corp-c")]})
    assert any("stop" in c and "metrics-push" in c for c in cmds), cmds
    assert (secrets_dir / "corp-c.token").exists(), "push off keeps the destination's files"


def test_put_body_never_logged(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    from swg_host_agent import metrics_push_ops as m

    seen: list[dict] = []
    monkeypatch.setattr(m, "apply", lambda body: seen.append(body) or {"state": "stopped", "destinations": []})
    caplog.set_level(logging.DEBUG)
    r = TestClient(app).put(AGENT_PATH, json={"enabled": False, "destinations": [_dest()]})
    assert r.status_code == 200, (r.status_code, r.text)
    assert seen and seen[0]["destinations"][0]["token"] == TOKEN
    assert TOKEN not in caplog.text and "BEGIN CERTIFICATE" not in caplog.text
    assert TOKEN not in r.text


def test_put_refusal_never_echoes_the_body(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    bad = {"enabled": True, "destinations": [{**_dest(), "name": "../" + TOKEN}]}
    r = TestClient(app).put(AGENT_PATH, json=bad)
    assert r.status_code == 400, (r.status_code, r.text)
    assert TOKEN not in r.text and TOKEN not in caplog.text


# ---------------------------------------------------------------- ruling W9-2 R4 items 2-3

import json  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
URL_CASES = json.loads((ROOT / "sidecar/tests/fixtures/w9_2_url_custody_cases.json").read_text(encoding="utf-8"))


def test_put_requires_the_agent_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """The push route sits behind host_agent_security_middleware like every other route."""
    from swg_host_agent import metrics_push_ops as m
    from swg_host_agent.auth import TOKEN_HEADER

    agent_token = secrets.token_hex(16)
    monkeypatch.setenv("SWG_HOST_AGENT_TOKEN", agent_token)
    monkeypatch.setattr(m, "apply", lambda body: {"state": "stopped", "destinations": []})
    client = TestClient(app)
    body = {"enabled": False, "destinations": []}
    ok = client.put(AGENT_PATH, json=body, headers={TOKEN_HEADER: agent_token})
    assert ok.status_code == 200, (ok.status_code, ok.text)
    assert client.put(AGENT_PATH, json=body).status_code == 401
    assert client.put(AGENT_PATH, json=body, headers={TOKEN_HEADER: "wrong-" + agent_token}).status_code == 401


@pytest.mark.parametrize("url", URL_CASES["refuse"])
def test_refuses_shared_url_cases(ops, monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    m, secrets_dir, _chowns, cmds, _state = ops
    monkeypatch.setattr(m, "data_cidrs", lambda: list(URL_CASES["data_cidrs"]))
    with pytest.raises(ValueError):
        m.apply({"enabled": True, "destinations": [{**_dest(), "url": url}]})
    assert not _listing(secrets_dir) and cmds == []


@pytest.mark.parametrize("url", URL_CASES["keep"])
def test_keeps_shared_url_cases(ops, monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    m, _secrets_dir, _chowns, _cmds, _state = ops
    monkeypatch.setattr(m, "data_cidrs", lambda: list(URL_CASES["data_cidrs"]))
    m.apply({"enabled": False, "destinations": [{**_dest(), "url": url}]})


# ---------------------------------------------------------------- ruling W9-2 R5 items 3, 7


def test_creates_the_tree_0700_owned_by_nobody(ops) -> None:
    m, secrets_dir, chowns, _cmds, _state = ops
    assert not secrets_dir.parent.parent.exists()
    m.apply({"enabled": False, "destinations": [_dest()]})
    for d in (secrets_dir.parent.parent, secrets_dir.parent, secrets_dir):
        assert d.is_dir() and not d.is_symlink(), d
        assert stat.S_IMODE(d.stat().st_mode) == 0o700, (d, oct(d.stat().st_mode))
        assert (str(d), 65534, 65534) in chowns, (d, chowns)


def test_refuses_a_symlinked_folder(ops, tmp_path: Path) -> None:
    m, secrets_dir, _chowns, cmds, _state = ops
    outside = tmp_path / "outside"
    outside.mkdir()
    secrets_dir.parent.parent.mkdir()
    secrets_dir.parent.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError):
        m.apply({"enabled": True, "destinations": [_dest()]})
    assert not any(outside.rglob("*")) and cmds == []


def test_refuses_a_ca_that_is_not_a_certificate(ops) -> None:
    m, secrets_dir, _chowns, cmds, _state = ops
    with pytest.raises(ValueError):
        m.apply({"enabled": True, "destinations": [{**_dest(), "ca_pem": NOT_A_CERT}]})
    assert not _listing(secrets_dir) and cmds == []


def test_data_subnet_is_the_interface_prefix_plus_the_address(monkeypatch: pytest.MonkeyPatch) -> None:
    from swg_host_agent import metrics_push_ops as m

    monkeypatch.setenv("SWG_DATA_IP", "192.0.2.79")
    ip_json = [
        {"ifname": "ens3", "addr_info": [{"family": "inet", "local": "198.51.100.10", "prefixlen": 24}]},
        {"ifname": "ens4", "addr_info": [{"family": "inet", "local": "192.0.2.79", "prefixlen": 24}]},
    ]
    monkeypatch.setattr(m, "_ip_addr_json", lambda: ip_json)
    assert m.data_cidrs() == ["192.0.2.79/32", "192.0.2.0/24"]
    monkeypatch.setattr(m, "_ip_addr_json", lambda: [])
    assert m.data_cidrs() == ["192.0.2.79/32"], "no interface holds it: the address alone"


def test_reply_reports_the_data_subnet(ops, monkeypatch: pytest.MonkeyPatch) -> None:
    m, _secrets_dir, _chowns, _cmds, _state = ops
    monkeypatch.setattr(m, "data_cidrs", lambda: ["192.0.2.79/32", "192.0.2.0/24"])
    out = m.apply({"enabled": False, "destinations": [_dest()]})
    assert out["data_cidrs"] == ["192.0.2.79/32", "192.0.2.0/24"]
    with pytest.raises(ValueError):
        m.apply({"enabled": False, "destinations": [{**_dest(), "url": "https://192.0.2.5/api/v1/push"}]})
