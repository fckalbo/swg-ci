"""Envoy reload hook after edge policy snapshot (H5-19)."""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from sidecar.app import config as config_mod
from sidecar.app.edge_policy import envoy_reload as er_mod


@pytest.mark.asyncio
async def test_trigger_envoy_policy_reload_makes_no_envoy_admin_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even with admin URLs configured, no POST is made."""
    monkeypatch.setattr(config_mod, "ENVOY_ADMIN_URLS", ["http://envoy-a:9901", "http://envoy-b:9901"])

    client = MagicMock()
    client.post = AsyncMock(return_value=MagicMock(status_code=200, text="OK"))
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr(httpx, "AsyncClient", lambda **_k: client)

    await er_mod.trigger_envoy_policy_reload()
    assert client.post.await_count == 0


def _non_docstring_strings(tree: ast.AST) -> list[tuple[int, str]]:
    doc_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                doc_ids.add(id(body[0].value))
    return [
        (n.lineno, n.value)
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in doc_ids
    ]


def find_drain_listeners_strings(root: Path) -> list[str]:
    """Return "<path relative to root's parent>:<line>" for each non-docstring string constant
    under root (every .py file) that contains drain_listeners. Comments are not constants."""
    offenders: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for lineno, value in _non_docstring_strings(tree):
            if "drain_listeners" in value:
                offenders.append(f"{path.relative_to(root.parent)}:{lineno}")
    return offenders


def test_drain_guard_exempts_docstrings_and_comments_but_not_constants(tmp_path: Path) -> None:
    ok_root = tmp_path / "ok" / "app"
    ok_root.mkdir(parents=True)
    (ok_root / "doc_only.py").write_text(
        '"""Never call /drain_listeners."""\n'
        "# drain_listeners is forbidden\n"
        "def f():\n"
        '    """drain_listeners closes every listener."""\n'
        "    # do not POST drain_listeners\n"
        "    return 1\n",
        encoding="utf-8",
    )
    assert find_drain_listeners_strings(ok_root) == []

    bad_root = tmp_path / "bad" / "app"
    bad_root.mkdir(parents=True)
    (bad_root / "real_call.py").write_text(
        '"""Docstring."""\n'
        "def f(base):\n"
        '    return base + "/drain_listeners"\n',
        encoding="utf-8",
    )
    assert find_drain_listeners_strings(bad_root) == ["app/real_call.py:3"]


def test_no_drain_listeners_string_in_sidecar_app() -> None:
    """Source guard: nothing under sidecar/app may build a drain_listeners request.

    It cannot catch a path built from pieces (for example "drain_" + "listeners").
    """
    app_dir = Path(__file__).resolve().parents[1] / "app"
    offenders = find_drain_listeners_strings(app_dir)
    assert not offenders, (
        "Envoy /drain_listeners must never be called from the sidecar: Envoy has no per-listener "
        "drain, a graceful drain closes EVERY listener after the drain time (600 s) and never "
        "rebinds them while /ready stays LIVE, so the data plane dies about 10 minutes after a "
        "policy change (regression from c748dd37; see 85461837). Policy reaches Envoy through the "
        "Wasm filter's own bundle fetch. Offending strings: " + ", ".join(offenders)
    )
