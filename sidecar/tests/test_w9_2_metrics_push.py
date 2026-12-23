"""W9-2 ruling R2 item 6: the push control plane, sidecar side (design §4.6).

* Routes (control router, superadmin only): ``GET|PUT /admin/metrics-export/push`` (the switch),
  ``POST /admin/metrics-export/destinations``, ``DELETE /admin/metrics-export/destinations/{name}``.
* Every change goes through ``guarded_admin_change``: trail down, no Mongo write, no host-agent call.
* Mongo (``metrics_push``) keeps name, url, profile and a 12-hex SHA-256 prefix of the CA and of the
  token. Never the token, never the CA PEM; the audit rows and the logs neither.
* The secrets travel once, in the host-agent PUT that adds the destination. Later PUTs list the
  destination without them (the agent keeps its files).
* Stop rule: removing the last destination or switching push off sends a PUT the agent stops on
  (``destinations == []`` or ``enabled == false``).
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import secrets
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

from sidecar.app import admin_audit_chain
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env

PUSH = "/admin/metrics-export/push"
DESTS = "/admin/metrics-export/destinations"
AGENT_PATH = "/v1/metrics/remote-write"
TOKEN = "w9-2-canary-" + secrets.token_hex(16)
SECRET_KEYS = {"token", "ca_pem", "password", "secret", "credentials"}


def _ca_pem() -> str:
    from sidecar.tests.test_w9_2_metrics_packs import _ca_pem as pem

    return pem()


def _prefix(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


class FakeCollection:
    """Equality-match Mongo stand-in (the routes never need operators in filters)."""

    def __init__(self) -> None:
        self.docs: list[dict] = []

    def _match(self, filt: dict | None):
        filt = filt or {}
        return [d for d in self.docs if all(d.get(k) == v for k, v in filt.items())]

    async def insert_one(self, doc: dict):
        self.docs.append(dict(doc))
        return MagicMock(inserted_id=len(self.docs))

    async def find_one(self, filt=None, *_a, **_k):
        hits = self._match(filt)
        return dict(hits[0]) if hits else None

    def find(self, filt=None, *_a, **_k):
        hits = [dict(d) for d in self._match(filt)]

        class _Cursor:
            def sort(self, *_a, **_k):
                return self

            async def to_list(self, *_a, **_k):
                return hits

            def __aiter__(self):
                async def gen():
                    for h in hits:
                        yield h

                return gen()

        return _Cursor()

    async def update_one(self, filt, update, upsert: bool = False, **_k):
        hits = self._match(filt)
        if hits:
            hits[0].update(update.get("$set") or {})
        elif upsert:
            self.docs.append({**filt, **(update.get("$set") or {}), **(update.get("$setOnInsert") or {})})
        return MagicMock(modified_count=len(hits[:1]), upserted_id=None)

    async def replace_one(self, filt, doc, upsert: bool = False, **_k):
        hits = self._match(filt)
        if hits:
            self.docs[self.docs.index(hits[0])] = dict(doc)
        elif upsert:
            self.docs.append(dict(doc))
        return MagicMock(modified_count=len(hits[:1]))

    async def delete_one(self, filt, **_k):
        hits = self._match(filt)
        if hits:
            self.docs.remove(hits[0])
        return MagicMock(deleted_count=len(hits[:1]))

    async def count_documents(self, filt=None, **_k):
        return len(self._match(filt))


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from sidecar.app import metrics_push

    e = session_env(monkeypatch, tmp_path, [account("root", ["superadmin"]), account("aud", ["auditor"])])
    store = FakeCollection()
    monkeypatch.setattr(
        database_mod, "authenticated_collection", lambda name: store if name == "metrics_push" else None
    )
    calls: list[tuple] = []

    async def agent(method, path, json=None, *, timeout=None):
        calls.append((method, path, copy.deepcopy(json), timeout))
        if (method, path) == ("PUT", AGENT_PATH):
            on = bool(json["enabled"]) and bool(json["destinations"])
            return {"state": "running" if on else "stopped", "destinations": [d["name"] for d in json["destinations"]]}
        return {}

    monkeypatch.setattr(metrics_push, "host_agent_request", agent)
    rows: list[dict] = []
    real = admin_audit_chain.record_admin_change

    async def record(*a, **k):
        rows.append(copy.deepcopy(k))
        return await real(*a, **k)

    monkeypatch.setattr(admin_audit_chain, "record_admin_change", record)
    return e, store, calls, rows


def _dest(name: str = "corp-mimir", **over) -> dict:
    d = {
        "name": name,
        "url": f"https://{name}.example.test/api/v1/push",
        "profile": "operations",
        "ca_pem": _ca_pem(),
        "token": TOKEN,
    }
    d.update(over)
    return d


def _agent_puts(calls) -> list[dict]:
    return [body for method, path, body, _t in calls if (method, path) == ("PUT", AGENT_PATH)]


def test_push_routes_are_a_control_router() -> None:
    from sidecar.app import metrics_push

    assert ("control", metrics_push.router) in app_main.ROUTER_GROUPS


def test_superadmin_only(env) -> None:
    _, store, calls, _ = env
    with TestClient(app_main.app) as client:
        sid = login(client, "aud")[1]
        assert client.post(DESTS, json=_dest(), headers=cookie_header(sid)).status_code == 403
        assert client.put(PUSH, json={"enabled": True}, headers=cookie_header(sid)).status_code == 403
        assert client.delete(f"{DESTS}/corp-mimir", headers=cookie_header(sid)).status_code == 403
    assert store.docs == [] and _agent_puts(calls) == []


def test_add_keeps_no_secret_and_sends_it_once(env, caplog: pytest.LogCaptureFixture) -> None:
    _, store, calls, rows = env
    caplog.set_level(logging.DEBUG)
    dest = _dest()
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(DESTS, json=dest, headers=cookie_header(sid))
        assert r.status_code == 200, (r.status_code, r.text)
        assert TOKEN not in r.text

        # Mongo: fields kept, secrets as a 12-hex SHA-256 prefix only.
        (doc,) = [d for d in store.docs if d.get("name") == "corp-mimir"]
        assert doc["url"] == dest["url"] and doc["profile"] == "operations"
        assert doc["token_sha256"] == _prefix(TOKEN)
        assert doc["ca_sha256"] == _prefix(dest["ca_pem"])
        assert not SECRET_KEYS & set(doc), doc
        dumped = json.dumps(store.docs, default=str)
        assert TOKEN not in dumped and "BEGIN CERTIFICATE" not in dumped

        # The add PUT carries the secrets (the agent writes them 0600); explicit timeout.
        (first,) = _agent_puts(calls)
        assert set(first) == {"enabled", "destinations"}
        (sent,) = first["destinations"]
        assert set(sent) == {"name", "url", "profile", "ca_pem", "token"}
        assert sent["token"] == TOKEN and sent["ca_pem"] == dest["ca_pem"]
        assert all(t is not None for _m, _p, _b, t in calls)

        # Switching push on lists the destination without its secrets.
        on = client.put(PUSH, json={"enabled": True}, headers=cookie_header(sid))
        assert on.status_code == 200, on.text
        second = _agent_puts(calls)[-1]
        assert second["enabled"] is True
        assert [set(d) for d in second["destinations"]] == [{"name", "url", "profile"}]

        listed = client.get(PUSH, headers=cookie_header(sid))
        assert listed.status_code == 200 and TOKEN not in listed.text and "BEGIN CERTIFICATE" not in listed.text

    assert TOKEN not in json.dumps(rows, default=str), "token in an audit row"
    assert TOKEN not in caplog.text, "token in the sidecar log"


def test_trail_down_means_no_effect(env, monkeypatch: pytest.MonkeyPatch) -> None:
    _, store, calls, _ = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.post(DESTS, json=_dest(), headers=cookie_header(sid)).status_code == 200
        before_docs, before_calls = copy.deepcopy(store.docs), len(calls)

        monkeypatch.setattr(
            admin_audit_chain, "record_admin_change", AsyncMock(side_effect=RuntimeError("trail down"))
        )
        r = client.post(DESTS, json=_dest("other"), headers=cookie_header(sid))
        assert r.status_code == 503, (r.status_code, r.text)
        r = client.delete(f"{DESTS}/corp-mimir", headers=cookie_header(sid))
        assert r.status_code == 503, (r.status_code, r.text)
        r = client.put(PUSH, json={"enabled": True}, headers=cookie_header(sid))
        assert r.status_code == 503, (r.status_code, r.text)
    assert store.docs == before_docs
    assert len(calls) == before_calls, calls[before_calls:]


def test_agent_down_means_no_destination(env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import metrics_push

    _, store, _calls, _ = env

    async def down(*_a, **_k):
        raise httpx.ConnectError("agent socket missing")

    monkeypatch.setattr(metrics_push, "host_agent_request", down)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(DESTS, json=_dest(), headers=cookie_header(sid))
        assert r.status_code == 503, (r.status_code, r.text)
        assert TOKEN not in r.text
    assert not [d for d in store.docs if d.get("name") == "corp-mimir"], "destination saved without its secret files"


def test_stop_rule(env) -> None:
    _, _store, calls, _ = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.put(PUSH, json={"enabled": True}, headers=cookie_header(sid)).status_code == 200
        for name in ("corp-a", "corp-b"):
            assert client.post(DESTS, json=_dest(name), headers=cookie_header(sid)).status_code == 200

        assert client.delete(f"{DESTS}/corp-a", headers=cookie_header(sid)).status_code == 200
        body = _agent_puts(calls)[-1]
        assert body["enabled"] is True and [d["name"] for d in body["destinations"]] == ["corp-b"]

        # Last destination removed: the agent is told to run nothing.
        r = client.delete(f"{DESTS}/corp-b", headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert _agent_puts(calls)[-1] == {"enabled": True, "destinations": []}
        assert r.json().get("state") == "stopped", r.json()

        # Push off with a destination left: same stop, the destination is kept (secrets stay on the host).
        assert client.post(DESTS, json=_dest("corp-c"), headers=cookie_header(sid)).status_code == 200
        off = client.put(PUSH, json={"enabled": False}, headers=cookie_header(sid))
        assert off.status_code == 200, off.text
        last = _agent_puts(calls)[-1]
        assert last["enabled"] is False and [d["name"] for d in last["destinations"]] == ["corp-c"]
        assert off.json().get("state") == "stopped", off.json()


@pytest.mark.parametrize(
    "over",
    [
        {"name": "../etc"},
        {"name": "Corp Mimir"},
        {"url": "http://mimir.example.test/api/v1/push"},
        {"url": "https://127.0.0.1/api/v1/push"},
        {"url": "https://172.31.2.3/api/v1/push"},
        {"profile": "everything"},
        {"token": ""},
        {"ca_pem": "not a certificate"},
    ],
    ids=["name-dotdot", "name-space", "http", "loopback", "docker-subnet", "profile", "no-token", "bad-ca"],
)
def test_add_refuses_before_any_effect(env, over: dict) -> None:
    _, store, calls, rows = env
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(DESTS, json=_dest(**over), headers=cookie_header(sid))
        assert r.status_code in (400, 422), (r.status_code, r.text)
        assert TOKEN not in r.text
    assert store.docs == [] and _agent_puts(calls) == [] and rows == []


# ---------------------------------------------------------------- ruling W9-2 R5 items 6, 7, 9


SAMPLE_METRICS = """# HELP prometheus_remote_storage_queue_highest_sent_timestamp_seconds x
# TYPE prometheus_remote_storage_queue_highest_sent_timestamp_seconds gauge
prometheus_remote_storage_queue_highest_sent_timestamp_seconds{remote_name="corp-a",url="https://corp-a.example.test/api/v1/push"} 1.7665e+09
prometheus_remote_storage_queue_highest_sent_timestamp_seconds{remote_name="corp-b",url="https://corp-b.example.test/api/v1/push"} 1.7664e+09
prometheus_remote_storage_samples_failed_total{remote_name="corp-a",url="https://corp-a.example.test/api/v1/push"} 0
prometheus_remote_storage_samples_failed_total{remote_name="corp-b",url="https://corp-b.example.test/api/v1/push"} 42
prometheus_remote_storage_samples_dropped_total{remote_name="corp-b",url="https://corp-b.example.test/api/v1/push"} 7
"""


def test_push_status_reports_delivery_from_metrics_push(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """R5 item 6 (§4.5): last sent, failed, dropped and "failing since" come from metrics-push's /metrics."""
    from sidecar.app import metrics_push

    async def read():
        return SAMPLE_METRICS

    monkeypatch.setattr(metrics_push, "_read_push_metrics", read)
    monkeypatch.setattr(metrics_push.time, "time", lambda: 1.7665e9 + 30)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.put(PUSH, json={"enabled": True}, headers=cookie_header(sid)).status_code == 200
        for name in ("corp-a", "corp-b"):
            assert client.post(DESTS, json=_dest(name), headers=cookie_header(sid)).status_code == 200
        got = {d["name"]: d["delivery"] for d in client.get(PUSH, headers=cookie_header(sid)).json()["destinations"]}
    assert got["corp-a"]["state"] == "ok" and got["corp-a"]["last_sent_at"] == 1.7665e9
    assert got["corp-a"]["samples_failed"] == 0 and got["corp-a"]["failing_since"] is None
    b = got["corp-b"]
    assert b["state"] == "failing" and b["failing_since"] == 1.7664e9, b
    assert (b["samples_failed"], b["samples_dropped"]) == (42, 7)
    assert "metrics-push" in b["log"], "the row names the container log; Prometheus exports no error text"


def test_push_status_when_metrics_push_cannot_be_read(env, monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import metrics_push

    async def down():
        raise httpx.ConnectError("no metrics-push")

    monkeypatch.setattr(metrics_push, "_read_push_metrics", down)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.put(PUSH, json={"enabled": True}, headers=cookie_header(sid)).status_code == 200
        assert client.post(DESTS, json=_dest("corp-a"), headers=cookie_header(sid)).status_code == 200
        (row,) = client.get(PUSH, headers=cookie_header(sid)).json()["destinations"]
    assert row["delivery"]["state"] == "unknown" and row["delivery"]["last_sent_at"] is None


def test_data_subnet_from_the_agent_is_refused_next_time(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """R5 item 7: the agents know the data interface prefix; the sidecar keeps the last one they report."""
    from sidecar.app import config, metrics_push

    _, _store, calls, _ = env
    monkeypatch.setattr(config, "SWG_DATA_IP", "192.0.2.79", raising=False)

    async def agent(method, path, json=None, *, timeout=None):
        calls.append((method, path, copy.deepcopy(json), timeout))
        return {"state": "stopped", "destinations": [d["name"] for d in json["destinations"]],
                "data_cidrs": ["192.0.2.79/32", "192.0.2.0/24"]}  # fmt: skip

    monkeypatch.setattr(metrics_push, "host_agent_request", agent)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        assert client.post(DESTS, json=_dest("corp-a"), headers=cookie_header(sid)).status_code == 200
        n = len(_agent_puts(calls))
        r = client.post(DESTS, json=_dest("corp-b", url="https://192.0.2.5/api/v1/push"), headers=cookie_header(sid))
        assert r.status_code == 400 and "data-plane" in r.json()["detail"], (r.status_code, r.text)
        assert len(_agent_puts(calls)) == n, "refused before the agent call"


def test_agent_refusal_reason_is_shown(env, monkeypatch: pytest.MonkeyPatch) -> None:
    """The agent's 400 names the field only; the console shows it instead of a generic message."""
    from sidecar.app import metrics_push

    async def refuse(method, path, json=None, *, timeout=None):
        req = httpx.Request(method, "http://host-agent" + path)
        raise httpx.HTTPStatusError(
            "400", request=req, response=httpx.Response(400, request=req, json={"detail": "url refused: data-plane address"})
        )

    monkeypatch.setattr(metrics_push, "host_agent_request", refuse)
    with TestClient(app_main.app) as client:
        sid = login(client, "root")[1]
        r = client.post(DESTS, json=_dest("corp-a"), headers=cookie_header(sid))
    assert r.status_code == 400 and r.json()["detail"] == "url refused: data-plane address", r.text
    assert TOKEN not in r.text
