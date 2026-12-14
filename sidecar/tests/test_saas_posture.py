"""SaaS Data Posture — vault, sim sync, queue, degrade, hydrate, CASB isolation."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from sidecar.app.saas_posture import connector, queue, store, vault, worker
from sidecar.app.saas_posture.errors import GraphThrottleError
from sidecar.app.saas_posture.graph import HttpGraphClient, SimGraphClient
from sidecar.app.saas_posture.models import FORBIDDEN_COLLECTIONS, HONESTY


@pytest.fixture(autouse=True)
def _iso_vault_and_mem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SAAS_POSTURE_VAULT_DIR", str(tmp_path / "vault"))
    monkeypatch.setenv("SAAS_POSTURE_VAULT_MASTER", "unit-test-master-key")
    store._reset_mem_for_tests()
    yield
    store._reset_mem_for_tests()


def test_forbidden_collections_never_casb_or_access():
    assert "casb_rules" in FORBIDDEN_COLLECTIONS
    assert "access_grants" in FORBIDDEN_COLLECTIONS


def test_honesty_bans_overclaim_words():
    low = HONESTY.lower()
    assert "not full saas api casb" in low or "not casb-lite" in low
    assert "purview" in low or "not microsoft purview" in low
    # Must not claim real-time or remediating
    assert "real-time" not in low.replace("not real-time", "")
    assert "not" in low


def test_vault_roundtrip_no_plaintext_meta(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SAAS_POSTURE_VAULT_DIR", str(tmp_path / "v2"))
    # Salt with 0x7c used to break "|"-joined blobs; fixed layout must still round-trip.
    monkeypatch.setattr(vault.os, "urandom", lambda n: b"x" * (n - 1) + b"|")
    cert = b"-----BEGIN CERTIFICATE-----\nLAB\n-----END CERTIFICATE-----\n"
    key = b"-----BEGIN PRIVATE KEY-----\nLABKEY\n-----END PRIVATE KEY-----\n"
    meta = vault.store_client_cert(
        tenant_id="global",
        app_id="app-1",
        entra_tenant_id="entra-1",
        cert_pem=cert,
        key_pem=key,
    )
    assert "PRIVATE KEY" not in str(meta)
    assert meta["app_id"] == "app-1"
    loaded = vault.load_client_material("global")
    assert loaded is not None
    assert loaded["cert_pem"] == cert
    meta_txt = (tmp_path / "v2" / "global.meta.json").read_text()
    assert "PRIVATE KEY" not in meta_txt
    assert "LABKEY" not in meta_txt


def test_vault_loads_legacy_pipe_blob_when_salt_contains_pipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Legacy salt(16)+'|'+token must load even if salt itself contains 0x7c."""
    monkeypatch.setenv("SAAS_POSTURE_VAULT_DIR", str(tmp_path / "legacy"))
    monkeypatch.setenv("SAAS_POSTURE_VAULT_MASTER", "unit-test-master-key")
    salt = b"|" + (b"y" * 15)  # 16 bytes; naive split(b"|", 1) truncates
    assert len(salt) == 16 and b"|" in salt
    cert = b"-----BEGIN CERTIFICATE-----\nLEGACY\n-----END CERTIFICATE-----\n"
    key = b"-----BEGIN PRIVATE KEY-----\nLEGACYKEY\n-----END PRIVATE KEY-----\n"
    payload = {
        "app_id": "legacy-app",
        "entra_tenant_id": "entra-legacy",
        "cert_pem_b64": base64.b64encode(cert).decode("ascii"),
        "key_pem_b64": base64.b64encode(key).decode("ascii"),
    }
    token = vault._fernet(salt).encrypt(json.dumps(payload).encode("utf-8"))
    blob = salt + b"|" + token
    assert blob[16:17] == b"|"
    # Naive first-pipe split cannot recover this blob.
    bad_salt, _ = blob.split(b"|", 1)
    assert bad_salt != salt
    path = tmp_path / "legacy" / "global.blob"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(blob)
    loaded = vault.load_client_material("global")
    assert loaded is not None
    assert loaded["cert_pem"] == cert
    assert loaded["app_id"] == "legacy-app"


@pytest.mark.asyncio
async def test_ff_off_status_warn(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", False)
    st = await connector.status_payload("global")
    assert st["ff_saas_posture"] is False
    assert st["state"] == "not_configured"
    assert st["honesty_level"] == "WARN"


@pytest.mark.asyncio
async def test_sim_sync_creates_finding_and_metadata(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", True)
    monkeypatch.setattr("sidecar.app.config.SAAS_POSTURE_WORKER_EXTERNAL", False)
    await connector.enable_sim("global")
    out = await worker.run_sync_and_scan("global")
    assert out["ok"] is True
    assert out["upserted"] >= 2
    assert out["findings_created"] >= 1
    findings = await store.list_findings("global", status="open")
    assert any("US_SSN" in (f.get("signature_ids") or []) for f in findings)
    assert any("risky_oauth_app" in (f.get("signature_ids") or []) for f in findings)
    assert any("stale_guest" in (f.get("signature_ids") or []) for f in findings)
    alice = await store.list_findings("global", status="open", owner_upn="alice@contoso.test")
    assert len(alice) >= 1
    org_hits = [f for f in findings if f.get("item_id") == "sim-item-org"]
    assert org_hits == []
    st = out["status"]
    assert st["state"] == "connected"


@pytest.mark.asyncio
async def test_chaos_throttle_degrades(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", True)
    await connector.enable_sim("global")
    await connector.inject_chaos("global", "throttle")
    out = await worker.run_sync_and_scan("global")
    assert out["ok"] is False
    assert out["reason"] == "throttled_until"
    st = out["status"]
    assert st["state"] == "degraded"
    assert st["reason"] == "throttled_until"


@pytest.mark.asyncio
async def test_chaos_cert_expiring(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", True)
    await connector.enable_sim("global")
    await connector.inject_chaos("global", "cert_expiring")
    st = await connector.status_payload("global")
    assert st["state"] == "degraded"
    assert st["reason"] == "cert_expiring"


@pytest.mark.asyncio
async def test_revoke_consent(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", True)
    await connector.enable_sim("global")
    await worker.run_sync_and_scan("global")
    st = await connector.revoke_consent("global")
    assert st["state"] == "not_configured"
    assert st["reason"] == "scope_missing"


@pytest.mark.asyncio
async def test_http_graph_429_maps_throttle():
    class Resp:
        status_code = 429
        headers = {"Retry-After": "60"}

    async def transport(method, url):
        return Resp()

    client = HttpGraphClient(
        entra_tenant_id="t",
        app_id="a",
        cert_pem=b"c",
        key_pem=b"k",
        transport=transport,
    )
    with pytest.raises(GraphThrottleError) as ei:
        await client.list_external_shares()
    assert ei.value.until is not None


@pytest.mark.asyncio
async def test_queue_enqueue_without_redis_reports_unavailable(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("sidecar.app.saas_posture.queue.database.redis_client", None, raising=False)
    out = await queue.enqueue_candidates("global", [{"item_id": "x", "share_scope": "external"}])
    assert out["redis_ok"] is False
    assert out["enqueued"] == 0


@pytest.mark.asyncio
async def test_queue_roundtrip_fake_redis(monkeypatch: pytest.MonkeyPatch):
    """Minimal fake redis covering xadd/xgroup/xreadgroup/xack."""
    stream: dict[str, list] = {}
    groups: set[str] = set()
    seq = 0

    class FakeRedis:
        async def xgroup_create(self, name, group, id="0", mkstream=False):
            if group in groups:
                raise Exception("BUSYGROUP Consumer Group name already exists")
            groups.add(group)
            stream.setdefault(name, [])

        async def xadd(self, name, fields, maxlen=None):
            nonlocal seq
            seq += 1
            mid = f"1-{seq}"
            stream.setdefault(name, []).append((mid, dict(fields)))
            return mid

        async def xreadgroup(self, group, consumer, streams=None, count=1, block=0):
            name = next(iter(streams or {}))
            msgs = stream.get(name) or []
            if not msgs:
                return []
            take = msgs[:count]
            stream[name] = msgs[count:]
            return [[name, take]]

        async def xack(self, name, group, *ids):
            return len(ids)

        async def xlen(self, name):
            return len(stream.get(name) or [])

    monkeypatch.setattr("sidecar.app.saas_posture.queue.database.redis_client", FakeRedis())
    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", True)
    enq = await queue.enqueue_candidates(
        "global",
        [
            {
                "item_id": "sim-item-ssn",
                "name": "payroll-export.txt",
                "share_scope": "anonymous",
                "mime_type": "text/plain",
                "size_bytes": 80,
                "owner_upn": "alice@contoso.test",
                "_sim_content": b"SSN: 212-55-1234\n",
            }
        ],
    )
    assert enq["redis_ok"] is True
    assert enq["enqueued"] == 1
    batch = await worker.consume_stream_batch(consumer="test-c", count=5)
    assert batch["processed"] == 1
    assert batch["findings_created"] >= 1


@pytest.mark.asyncio
async def test_finding_detail_remediation_and_advisory(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", True)
    await connector.enable_sim("global")
    await worker.run_sync_and_scan("global")
    findings = await store.list_findings("global")
    content = next(f for f in findings if "US_SSN" in (f.get("signature_ids") or []))
    inv = await store.get_inventory_item("global", content["item_id"])
    copy = worker.remediation_copy(content, web_url=(inv or {}).get("web_url"))
    assert "Not full SaaS API CASB" in copy
    assert "auto-revoke" in copy.lower() or "advisory" in copy.lower()

    from sidecar.app.saas_posture import advisory

    with patch("sidecar.app.saas_posture.advisory.access_store.list_grants", AsyncMock(return_value=[])):
        adv = await advisory.outside_allow_for_finding(
            "global", web_url="https://contoso.sharepoint.com/sites/x"
        )
    assert adv["outside_allow"] is False
    assert "access_grants" in adv["honesty"]


@pytest.mark.asyncio
async def test_casb_decide_still_denies_full_saas_api(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.m3 import casb

    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", True)

    async def _empty_rules(**_k):
        return []

    with patch("sidecar.app.m3.casb.list_rules", _empty_rules):
        result = await casb.decide(host="drive.google.com", path="/", method="GET")
    assert result["claims"]["full_saas_api_casb"] is False


@pytest.mark.asyncio
async def test_hydrate_saas_posture_source(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.correlation import hydrate

    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", True)
    monkeypatch.setattr("sidecar.app.config.FF_CORRELATOR_ENABLED", True)
    monkeypatch.setattr("sidecar.app.config.DLP_ENABLED", False)
    monkeypatch.setattr("sidecar.app.config.GOBLIN_HOP_URL", "")

    await connector.enable_sim("global")
    await worker.run_sync_and_scan("global")

    doc = {
        "tenant_id": "global",
        "trace_id": "tr_saas_test_001",
        "person": "alice@contoso.test",
        "hosts": ["example.com"],
        "qnames": [],
        "timeline": [],
        "dlp_event_ids": [],
        "email_refs": [],
    }

    async def _noop_mail():
        return {
            "configured": False,
            "honesty": "mail off",
            "detail": "off",
            "emitter": {"configured": False},
        }

    with patch("sidecar.app.correlation.hydrate.email_pack.mail_pack_status", _noop_mail):
        with patch(
            "sidecar.app.correlation.hydrate.store.serialize_case",
            return_value={
                "trace_id": doc["trace_id"],
                "person": doc["person"],
                "timeline": [],
                "timeline_by_source": {},
                "email_refs": [],
            },
        ):
            out = await hydrate.hydrate_case_detail(doc)

    sources = (out.get("one_screen") or {}).get("sources") or []
    ids = {s["id"]: s for s in sources if isinstance(s, dict)}
    assert "saas_posture" in ids
    assert ids["saas_posture"]["status"] == "populated"
    assert ids["saas_posture"]["count"] >= 1
    assert out["claims"]["full_saas_api_casb"] is False


@pytest.mark.asyncio
async def test_hydrate_ff_off_not_configured(monkeypatch: pytest.MonkeyPatch):
    from sidecar.app.correlation import hydrate

    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", False)
    monkeypatch.setattr("sidecar.app.config.FF_CORRELATOR_ENABLED", False)
    monkeypatch.setattr("sidecar.app.config.DLP_ENABLED", False)
    monkeypatch.setattr("sidecar.app.config.GOBLIN_HOP_URL", "")

    doc = {
        "tenant_id": "global",
        "trace_id": "tr_saas_off",
        "person": "alice@contoso.test",
        "hosts": [],
        "qnames": [],
        "timeline": [],
        "dlp_event_ids": [],
        "email_refs": [],
    }

    async def _noop_mail():
        return {"configured": False, "honesty": "off", "detail": "off", "emitter": {}}

    with patch("sidecar.app.correlation.hydrate.email_pack.mail_pack_status", _noop_mail):
        with patch(
            "sidecar.app.correlation.hydrate.store.serialize_case",
            return_value={
                "trace_id": doc["trace_id"],
                "timeline": [],
                "timeline_by_source": {},
                "email_refs": [],
            },
        ):
            out = await hydrate.hydrate_case_detail(doc)
    row = next(s for s in out["one_screen"]["sources"] if s["id"] == "saas_posture")
    assert row["status"] == "not_configured"


def test_chunk_b64_helper():
    raw = b"hello"
    assert base64.b64decode(worker.chunk_b64_for_engine(raw)) == raw


@pytest.mark.asyncio
async def test_sim_chaos_scope():
    from sidecar.app.saas_posture.errors import GraphScopeError

    c = SimGraphClient(chaos="scope_missing")
    with pytest.raises(GraphScopeError):
        await c.list_external_shares()


@pytest.mark.asyncio
async def test_fixture_transport_shared_with_me():
    from sidecar.app.saas_posture.fixture_transport import make_fixture_transport

    tr = make_fixture_transport()
    resp = await tr("GET", "https://graph.microsoft.com/v1.0/me/drive/sharedWithMe")
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body.get("value"), list)
    assert any(x.get("id") == "fx-item-ssn" for x in body["value"])


@pytest.mark.asyncio
async def test_fixture_mode_sync_findings(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("sidecar.app.config.FF_SAAS_POSTURE", True)
    monkeypatch.setattr("sidecar.app.config.SAAS_POSTURE_WORKER_EXTERNAL", False)
    monkeypatch.setattr("sidecar.app.config.SAAS_POSTURE_GRAPH_MODE", "fixture")
    await connector.enable_fixture("global")
    st = await connector.status_payload("global")
    assert st.get("graph_mode") == "fixture"
    out = await worker.run_sync_and_scan("global")
    assert out["ok"] is True, out
    assert out["upserted"] >= 2
    findings = await store.list_findings("global", status="open")
    assert any("US_SSN" in (f.get("signature_ids") or []) for f in findings), findings
    assert any(f.get("item_id") == "fx-item-ssn" or "fx-item" in str(f.get("item_id")) for f in findings) or any(
        "US_SSN" in (f.get("signature_ids") or []) for f in findings
    )
    # org-only not content finding
    assert not any(f.get("item_id") == "fx-item-org" for f in findings)
    assert any("risky_oauth_app" in (f.get("signature_ids") or []) for f in findings)


@pytest.mark.asyncio
async def test_http_client_parses_fixture_transport():
    from sidecar.app.saas_posture.fixture_transport import make_fixture_transport
    from sidecar.app.saas_posture.graph import HttpGraphClient

    client = HttpGraphClient(
        entra_tenant_id="t",
        app_id="a",
        cert_pem=b"c",
        key_pem=b"k",
        transport=make_fixture_transport(),
    )
    result = await client.list_external_shares()
    assert len(result["items"]) >= 2
    apps = await client.list_risky_oauth_apps()
    assert any(a.risk == "high" for a in apps)
    guests = await client.list_stale_guests()
    assert any("guest.old" in g.upn for g in guests)
    ssn = next(i for i in result["items"] if i.item_id == "fx-item-ssn")
    raw = await client.download_item(ssn, max_bytes=10_000)
    assert b"212-55-1234" in raw
