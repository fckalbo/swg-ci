"""W2-PF25 / N16: edge intake accepts the filter's decided_by vocabulary (one table).

Proof attempt 9: allow-list answers from the proxy's own lists were rejected
(``swg_edge_decision_rejected_total{reason="decided_by"}``) because the filter sends
plan words (``allow_list``, …) while intake only accepted legacy ``l1_*`` aliases.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import BackgroundTasks

from sidecar.app import classifier_io, classifier_routes, database
from sidecar.app.auth import Identity, set_identity_context
from sidecar.app.classifier_io import normalize_decided_by
from sidecar.tests.coalesce_fakes import ClockRedis

_REPO_ROOT = Path(__file__).resolve().parents[2]
_FILTER_SRC = _REPO_ROOT / "my-wasm-filter" / "src"
_PLAIN_REASON_JS = (
    _REPO_ROOT / "admin-ui" / "src" / "features" / "investigate" / "lib" / "plainReason.js"
)

_DECIDED_BY_CONST_RE = re.compile(
    r'pub\s+const\s+DECIDED_BY_[A-Z0-9_]+\s*:\s*&str\s*=\s*"([a-z0-9_]+)"'
)
_DECIDED_BY_LITERAL_RE = re.compile(
    r'decided_by\s*:\s*"([a-z0-9_]+)"'
    r'|decided_by\s*=\s*"([a-z0-9_]+)"'
)
_PLAIN_REASON_KEY_RE = re.compile(
    r"^\s{4}([a-z_][a-z0-9_]*)\s*:\s*\(\)\s*=>",
    re.MULTILINE,
)


def _identity() -> Identity:
    return Identity(user_id="envoy-wasm", tenant_id="global", claims={}, roles=["classifier"])


def _filter_decided_by_emits() -> set[str]:
    """Every DECIDED_BY_* constant and decided_by string literal under my-wasm-filter/src/."""
    found: set[str] = set()
    for path in _FILTER_SRC.rglob("*.rs"):
        text = path.read_text(encoding="utf-8")
        found.update(_DECIDED_BY_CONST_RE.findall(text))
        if path.name.endswith("_tests.rs") or path.name.endswith("_test.rs"):
            continue
        for a, b in _DECIDED_BY_LITERAL_RE.findall(text):
            lit = a or b
            if lit:
                found.add(lit)
    assert found, f"no decided_by emits found under {_FILTER_SRC}"
    return found


def _plain_reason_keys() -> set[str]:
    text = _PLAIN_REASON_JS.read_text(encoding="utf-8")
    keys = set(_PLAIN_REASON_KEY_RE.findall(text))
    assert "allow_list" in keys and "block_list" in keys and "override" in keys
    return keys


def _expected_plan(emit: str) -> str:
    """Activity plan word for a filter emit (normalize_decided_by + intake table after the fix)."""
    plan = normalize_decided_by(emit)
    assert plan is not None, f"filter emit {emit!r} has no Activity plan mapping"
    return plan


class _MemMongo:
    def __init__(self) -> None:
        self.docs: list[dict] = []

    async def insert_many(self, docs):
        self.docs.extend(docs)

    async def insert_one(self, doc):
        self.docs.append(doc)

    async def find_one_and_update(self, query, update, sort=None):
        for d in reversed(self.docs):
            if all(d.get(k) == v for k, v in query.items()):
                d.update(update.get("$set") or {})
                return d
        return None


@pytest.fixture
def activity_rows(monkeypatch):
    mongo = _MemMongo()
    monkeypatch.setattr(database, "mongo_collection", mongo)
    monkeypatch.setattr(database, "redis_client", ClockRedis())
    monkeypatch.setattr(classifier_io, "ensure_mongo_log_flusher", lambda: None)

    async def _direct(doc):
        mongo.docs.append(doc)

    monkeypatch.setattr(classifier_io, "_enqueue_mongo_doc", _direct)
    monkeypatch.setattr(classifier_io, "update_wildcard_last_seen", AsyncMock())
    monkeypatch.setattr(
        classifier_routes,
        "bind_classify_source",
        AsyncMock(return_value=("(no user)", MagicMock())),
    )
    set_identity_context("global", "envoy-wasm")
    return mongo.docs


def _edge_record(*, host: str, verdict: str, decided_by: str, status: int, record_id: str, **extra) -> dict:
    now_ms = int(time.time() * 1000)
    rec = {
        "ts_ms": now_ms,
        "client_ip": "10.9.9.9",
        "method": "GET",
        "host": host,
        "port": 80,
        "scheme": "http",
        "path_hash": "ab" * 32,
        "verdict": verdict,
        "decided_by": decided_by,
        "status": status,
        "response_flags": "-",
        "bytes_out": 0,
        "request_id": "",
        "record_id": record_id,
    }
    rec.update(extra)
    return rec


async def _ingest(records: list[dict]) -> dict:
    req = MagicMock()
    req.headers = {}
    req.json = AsyncMock(return_value={"records": records})
    tasks = BackgroundTasks()
    out = await classifier_routes.audit_edge_decisions(req, tasks, _identity())
    for task in list(tasks.tasks):
        result = task.func(*task.args, **task.kwargs)
        if hasattr(result, "__await__"):
            await result
    return out


def _verdict_for_plan(plan: str) -> str:
    if plan in {"block_list", "default_block", "port_refused"}:
        return "block"
    if plan == "degraded":
        return "block"
    return "allow"


@pytest.mark.asyncio
async def test_contract_every_filter_decided_by_is_accepted_and_stored(activity_rows):
    """Binding contract: DECIDED_BY_* / decided_by literals the filter can emit are accepted."""
    emits = sorted(_filter_decided_by_emits())
    records = []
    expected: list[tuple[str, str]] = []
    for i, emit in enumerate(emits):
        plan = _expected_plan(emit)
        verdict = _verdict_for_plan(plan)
        expected.append((f"emit-{i}.example", plan))
        records.append(
            _edge_record(
                host=f"emit-{i}.example",
                verdict=verdict,
                decided_by=emit,
                status=403 if verdict == "block" else 200,
                record_id=f"{i:032x}",
            )
        )
    out = await _ingest(records)
    assert out["accepted"] == len(emits), out
    assert not (out.get("rejected") or {}).get("decided_by"), out
    by_host = {}
    for d in activity_rows:
        host = (d.get("url") or "").split("/")[2].split(":")[0]
        by_host[host] = d["decided_by"]
    for host, plan in expected:
        assert by_host.get(host) == plan, (host, plan, by_host.get(host), out)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "alias,plan",
    [
        ("l1_block_list", "block_list"),
        ("l1_allow_list", "allow_list"),
        ("l1_suffix_allow", "suffix_allow"),
        ("bypass_appeal", "suffix_allow"),
    ],
)
async def test_legacy_aliases_land_as_plan_words(activity_rows, alias, plan):
    verdict = "block" if plan == "block_list" else "allow"
    rid = {
        "l1_block_list": "1" * 32,
        "l1_allow_list": "2" * 32,
        "l1_suffix_allow": "3" * 32,
        "bypass_appeal": "4" * 32,
    }[alias]
    out = await _ingest(
        [
            _edge_record(
                host=f"alias-{alias}.example",
                verdict=verdict,
                decided_by=alias,
                status=403 if verdict == "block" else 200,
                record_id=rid,
            )
        ]
    )
    assert out["accepted"] == 1, out
    assert activity_rows[-1]["decided_by"] == plan


@pytest.mark.asyncio
async def test_unknown_decided_by_is_rejected_and_counted(activity_rows):
    from sidecar.app import classifier_metrics

    before = classifier_metrics.swg_edge_decision_rejected_total.labels(reason="decided_by")._value.get()
    out = await _ingest(
        [
            _edge_record(
                host="unknown-db.example",
                verdict="allow",
                decided_by="made_up_source",
                status=200,
                record_id="a" * 32,
            )
        ]
    )
    assert out["accepted"] == 0, out
    assert (out.get("rejected") or {}).get("decided_by", 0) >= 1
    after = classifier_metrics.swg_edge_decision_rejected_total.labels(reason="decided_by")._value.get()
    assert after >= before + 1
    assert activity_rows == []


@pytest.mark.asyncio
async def test_edge_allow_block_and_override_show_plain_reason_keys(activity_rows):
    """Edge allow + edge block via intake; override via Activity writer (filter Miss → classify)."""
    keys = _plain_reason_keys()
    out = await _ingest(
        [
            _edge_record(
                host="allow.example",
                verdict="allow",
                decided_by="allow_list",
                status=200,
                record_id="b" * 32,
            ),
            _edge_record(
                host="block.example",
                verdict="block",
                decided_by="block_list",
                status=403,
                record_id="c" * 32,
            ),
        ]
    )
    assert out["accepted"] == 2, out

    await classifier_io.log_and_update_wildcard(
        url="http://override.example/",
        edge=None,
        heavy=None,
        final=None,
        verdict="rbi",
        ja3_hash=None,
        user_id="envoy-wasm",
        client_ip="10.9.9.9",
        channel="web",
        reason="override",
        decided_by="override",
        ai_used=False,
        status=302,
        skip_dedup=True,
    )

    by_host = {}
    for d in activity_rows:
        host = (d.get("url") or "").split("/")[2].split(":")[0]
        by_host[host] = d

    assert by_host["allow.example"]["decided_by"] == "allow_list"
    assert "allow_list" in keys
    assert by_host["block.example"]["decided_by"] == "block_list"
    assert "block_list" in keys
    assert by_host["override.example"]["decided_by"] == "override"
    assert "override" in keys


def test_one_vocab_table_covers_filter_emits_and_aliases():
    """After the fix: EDGE_DECIDED_BY_TO_PLAN is the single intake table."""
    from sidecar.app.classifier_io import EDGE_DECIDED_BY_TO_PLAN, edge_decided_by_plan_word

    emits = _filter_decided_by_emits()
    missing = sorted(emits - set(EDGE_DECIDED_BY_TO_PLAN))
    assert not missing, missing
    for alias in ("l1_block_list", "l1_allow_list", "l1_suffix_allow", "bypass_appeal"):
        assert edge_decided_by_plan_word(alias) is not None
    assert edge_decided_by_plan_word("made_up_source") is None


def test_sibling_edge_intake_fixed_sets_documented():
    """Sibling fixed-set checks on the edge intake (verdict / cached_from / flags)."""
    assert classifier_routes._EDGE_VERDICTS == frozenset({"allow", "block", "rbi", "warn"})
    from sidecar.app.block_page_i18n import DECIDED_BY_VALUES as PAGE_DB

    assert "override" in PAGE_DB and "allow_list" in PAGE_DB
    assert classifier_routes._EDGE_META_MAX == 64
