"""W9-2 ruling R4 item 1: remote_write URL custody reuses the product's canonical-address helper.

``sidecar/app/metrics_custody.py`` (new) decides whether a remote_write URL host is refused. It does not
write its own address parsing: it calls ``connect_policy._canonical_ip`` (``connect_policy.py:128-136``),
which unwraps IPv4-mapped IPv6 (``::ffff:127.0.0.1`` is 127.0.0.1), and refuses ``localhost`` after
stripping a trailing dot. The renderer (``scripts/integrations/prometheus_remote_write.py``) uses the
same module. The cases live in ``fixtures/w9_2_url_custody_cases.json`` and are shared with the Python
host-agent and the Go agent tests, so the three cannot drift (design §4.3).
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CASES = json.loads((ROOT / "sidecar/tests/fixtures/w9_2_url_custody_cases.json").read_text(encoding="utf-8"))
CUSTODY = ROOT / "sidecar/app/metrics_custody.py"
RENDERER = ROOT / "scripts/integrations/prometheus_remote_write.py"


def test_custody_reuses_the_canonical_ip_helper() -> None:
    assert CUSTODY.is_file(), f"missing {CUSTODY.relative_to(ROOT)}"
    tree = ast.parse(CUSTODY.read_text(encoding="utf-8"))
    imported = {
        (node.module, alias.name)
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    assert ("connect_policy", "_canonical_ip") in imported, imported
    # No second address parser of its own: ip_address() is called through _canonical_ip only.
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "ip_address"]
    assert not calls, "metrics_custody parses addresses itself; use connect_policy._canonical_ip"


def test_renderer_uses_the_custody_module() -> None:
    assert RENDERER.is_file(), f"missing {RENDERER.relative_to(ROOT)}"
    assert "metrics_custody" in RENDERER.read_text(encoding="utf-8")


@pytest.mark.parametrize("url", CASES["refuse"])
def test_custody_refuses(url: str) -> None:
    from sidecar.app import metrics_custody

    assert metrics_custody.refused_url_reason(url, data_cidrs=CASES["data_cidrs"]), url


@pytest.mark.parametrize("url", CASES["keep"])
def test_custody_keeps(url: str) -> None:
    from sidecar.app import metrics_custody

    assert metrics_custody.refused_url_reason(url, data_cidrs=CASES["data_cidrs"]) is None, url
