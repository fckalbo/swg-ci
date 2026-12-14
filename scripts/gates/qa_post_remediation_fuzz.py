#!/usr/bin/env python3
"""Adversarial fuzz harness for post-remediation QA (scoped modules only)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sidecar.app.dlp.classifier_io import parse_dlp_chunk_json
from sidecar.app import database as database_mod
from sidecar.app import metrics_api as metrics_mod


def fuzz_classifier_io() -> list[str]:
    findings: list[str] = []
    cases = [
        ("empty_str", ""),
        ("empty_list_json", "[]"),
        ("nested_dict", '{"a":{"b":{"c":1}}}'),
        ("binary_non_utf8", b"\xff\xfe\xfd"),
        ("oversize", b"x" * 5000),
        ("deep_json", "{" + ("{" * 200) + "}" * 200),
    ]
    for name, raw in cases:
        try:
            out = parse_dlp_chunk_json(raw)
            if not isinstance(out, dict):
                findings.append(f"classifier_io:{name} returned non-dict {type(out)}")
            if name == "empty_list_json" and out.get("reason") != "expected_object":
                findings.append(f"classifier_io:{name} expected expected_object got {out}")
        except Exception as exc:
            findings.append(f"classifier_io:{name} PANIC {type(exc).__name__}: {exc}")
    return findings


async def fuzz_authenticated_aggregate() -> list[str]:
    findings: list[str] = []

    class FakeColl:
        def aggregate(self, pipeline):
            async def _gen():
                if False:
                    yield {}

            return _gen()

    class FakeAdmin:
        async def command(self, _):
            return {"ok": 1}

    class FakeDB:
        def __getitem__(self, _):
            return FakeColl()

    class FakeClient:
        admin = FakeAdmin()

        def __getitem__(self, _):
            return FakeDB()

    database_mod.mongo_client = FakeClient()

    for bad in (42, {}, "not-a-list", None):
        try:
            await database_mod.authenticated_aggregate("dlp_events", bad)  # type: ignore[arg-type]
            findings.append(f"aggregate:bad_pipeline_{bad!r} did not raise")
        except ValueError:
            pass
        except Exception as exc:
            findings.append(f"aggregate:bad_pipeline_{bad!r} wrong exc {type(exc).__name__}")

    return findings


async def fuzz_metrics_deaf_blind() -> list[str]:
    findings: list[str] = []
    metrics_mod._metrics_cache.clear()
    metrics_mod._metrics_cache.update({"tenant": "", "payload": None, "ts": 0.0, "last_good": {"total_requests_24h": 999}})

    class Principal:
        tenant_id = "global"
        roles = ["auditor"]

    async def _boom():
        raise ConnectionError("mongo dead")

    database_mod.mongo_collection = MagicMock()
    metrics_mod._compute_dashboard_metrics = _boom  # type: ignore[method-assign]

    out = await metrics_mod.dashboard_metrics(principal=Principal())  # type: ignore[arg-type]
    if out.get("total_requests_24h") == 999 and out.get("degraded"):
        findings.append("metrics:last_good serves stale 999 with degraded=True (expected masking)")
    if out.get("total_requests_24h") == 999 and not out.get("degraded"):
        findings.append("metrics:CRITICAL stale last_good without degraded flag")

    # second call within TTL returns cached without re-attempt
    metrics_mod._compute_dashboard_metrics = AsyncMock(side_effect=AssertionError("should not call"))
    out2 = await metrics_mod.dashboard_metrics(principal=Principal())  # type: ignore[arg-type]
    if out2.get("total_requests_24h") == 999:
        findings.append("metrics:cache hit masks ongoing outage for 15s TTL (deaf window)")

    return findings


async def main() -> int:
    all_findings: list[str] = []
    all_findings.extend(fuzz_classifier_io())
    all_findings.extend(await fuzz_authenticated_aggregate())
    all_findings.extend(await fuzz_metrics_deaf_blind())

    print("=== ADVERSARIAL FUZZ RESULTS ===")
    if not all_findings:
        print("no anomalies")
    else:
        for f in all_findings:
            print(f)
    return 1 if any("CRITICAL" in f or "PANIC" in f for f in all_findings) else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
