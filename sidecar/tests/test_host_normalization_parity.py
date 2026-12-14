"""FA-037: shared host normalization vectors (Python sidecar vs Wasm)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sidecar.app.classifier_utils import normalize_hostname_idna

_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "host_normalization_vectors.json"


def _normalize_authority(authority: str) -> str:
    """Match Wasm `normalize_host` (:authority may include port)."""
    host = authority.split(":", 1)[0].strip().rstrip(".")
    return normalize_hostname_idna(host)


@pytest.fixture(scope="module")
def host_normalization_cases() -> list[dict[str, str]]:
    return json.loads(_FIXTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "case",
    json.loads(_FIXTURE.read_text(encoding="utf-8")),
    ids=lambda c: c["input"],
)
def test_host_normalization_vectors_python(case: dict[str, str]) -> None:
    assert _normalize_authority(case["input"]) == case["expected"]
