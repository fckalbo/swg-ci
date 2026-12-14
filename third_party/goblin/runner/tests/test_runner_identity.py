from __future__ import annotations

from pathlib import Path

from runner.runner_identity import resolve_runner_id


def test_runner_id_stable_on_disk(tmp_path: Path) -> None:
    state = tmp_path / "var"
    a = resolve_runner_id(state)
    b = resolve_runner_id(state)
    assert a == b
    assert a.startswith("runner-")