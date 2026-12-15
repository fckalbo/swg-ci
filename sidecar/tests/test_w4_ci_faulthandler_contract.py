"""W4-CI / W4-T1: N22b and browser-live modules must arm faulthandler dumps on hang.

Reproduce: these modules previously relied on outer gate timeouts with no stack dump.
Prefer pytest/Python ``faulthandler`` (``faulthandler_timeout`` / ``dump_traceback_later``);
do not require ``pytest-timeout`` in the sidecar venv.
"""

from __future__ import annotations

from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent

MODULES = (
    "test_pf28_edge_coverage.py",
    "test_block_page_browser_live.py",
    "test_appeal_https_browser_live.py",
    "test_w3_r1_r4_rbi_button_browser_live.py",
)


@pytest.mark.parametrize("name", MODULES)
def test_module_declares_faulthandler_timeout(name: str) -> None:
    text = (TESTS / name).read_text(encoding="utf-8")
    assert "FAULTHANDLER_TIMEOUT_SEC" in text, (
        f"{name} must declare FAULTHANDLER_TIMEOUT_SEC (W4-T1 hang dump budget)"
    )
    assert "faulthandler" in text.lower(), (
        f"{name} must arm faulthandler (pytest faulthandler_timeout or dump_traceback_later)"
    )


@pytest.mark.parametrize(
    "name",
    (
        "test_block_page_browser_live.py",
        "test_appeal_https_browser_live.py",
        "test_w3_r1_r4_rbi_button_browser_live.py",
    ),
)
def test_browser_live_header_documents_timeout(name: str) -> None:
    """Acceptance: browser-live modules document their timeout in the file header."""
    text = (TESTS / name).read_text(encoding="utf-8")
    header = text.split('"""', 2)[1] if text.startswith('"""') else text[:800]
    assert "timeout" in header.lower() or "FAULTHANDLER" in text[:1200], (
        f"{name} header must document the hang/faulthandler timeout (W4-T1 acceptance 5)"
    )


def test_faulthandler_helper_module_exists_and_arms() -> None:
    helper = TESTS / "faulthandler_hang.py"
    assert helper.is_file(), "sidecar/tests/faulthandler_hang.py required (W4-T1 helper)"
    # Import without pulling the whole app: load by path.
    import importlib.util

    spec = importlib.util.spec_from_file_location("faulthandler_hang", helper)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert hasattr(mod, "armed"), "helper must expose armed(timeout_sec) context manager"
    import faulthandler

    # Arm with a long timeout so this unit test never dumps; prove enable + cancel path.
    with mod.armed(3600.0):
        assert faulthandler.is_enabled()
    # cancel_dump_traceback_later leaves enable() on; just ensure no exception.
