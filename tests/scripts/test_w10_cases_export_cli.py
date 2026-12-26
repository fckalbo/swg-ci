"""W10 A37: ``swg-admin configure cases export <id>`` saves the case ZIP the route answers.

``POST /api/v1/cases/{id}/export`` answers the ZIP itself (``application/zip``, attachment file name), not
JSON. The CLI saves it under the name the appliance sends in Content-Disposition, else ``case-<id>.zip``,
or where ``--output/-o`` says, and prints ``{"saved_to", "bytes"}``. A refusal (non-2xx) exits non-zero and
saves nothing. The appliance here is a small HTTP server on 127.0.0.1; no real token is read or minted.
"""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CASE_ID = "65a1b2c3d4e5f60718293a4b"
TOKEN = "fixture-token-not-a-credential"
SERVER_NAME = f"amastan-case-{CASE_ID}-20261224T101500Z.zip"
ROUTE = f"/api/v1/cases/{CASE_ID}/export"


def _cli():
    spec = importlib.util.spec_from_file_location("swg_admin_cli_w10_cases", REPO / "scripts/ops/swg-admin.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _case_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("summary.json", json.dumps({"case_id": CASE_ID}))
        zf.writestr("manifest.json", json.dumps({"format_version": 2, "check_alg": "sha256"}))
        zf.writestr("README.txt", "Check value: the SHA-256 of this file. It is not a signature.\n")
    return buf.getvalue()


ZIP = _case_zip()
ZIP_HEADERS = {"Content-Type": "application/zip", "Content-Disposition": f'attachment; filename="{SERVER_NAME}"'}


class _Appliance:
    """Answers every POST with ``self.answer`` and records what the CLI sent."""

    def __init__(self) -> None:
        self.answer: tuple[int, dict[str, str], bytes] = (200, ZIP_HEADERS, ZIP)
        self.requests: list[dict] = []
        box = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - http.server API
                n = int(self.headers.get("Content-Length") or 0)
                box.requests.append(
                    {"path": self.path, "auth": self.headers.get("Authorization"), "body": self.rfile.read(n)}
                )
                code, headers, body = box.answer
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


@pytest.fixture
def appliance():
    box = _Appliance()
    yield box
    box.close()


@pytest.fixture
def cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    mod = _cli()

    def no_mint(*_a, **_k):
        raise AssertionError("the test must not mint or read a real token")

    def no_subprocess(*_a, **_k):
        raise AssertionError("swg-admin configure cases export must not run a local command")

    monkeypatch.setattr(mod, "_USE_TOKEN_CACHE", False)
    monkeypatch.setattr(mod, "_resolve_bearer_token", lambda roles=None: TOKEN)
    monkeypatch.setattr(mod, "_admin_jwt", no_mint)
    monkeypatch.setattr(subprocess, "run", no_subprocess)
    monkeypatch.setattr(subprocess, "Popen", no_subprocess)
    monkeypatch.chdir(tmp_path)
    return mod


def _export(mod, box: _Appliance, *extra: str, confirm: bool = True) -> int:
    argv = ["--base-url", box.url, "configure", "cases", "export", CASE_ID, *extra]
    return mod.main(argv + (["--confirm"] if confirm else []))


def _printed(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


def test_saves_the_zip_under_the_name_the_appliance_sends(cli, appliance, tmp_path, capsys) -> None:
    assert _export(cli, appliance) == 0
    saved = (tmp_path / SERVER_NAME).resolve()
    assert saved.read_bytes() == ZIP
    with zipfile.ZipFile(saved) as zf:
        assert json.loads(zf.read("manifest.json"))["format_version"] == 2
    assert _printed(capsys) == {"saved_to": str(saved), "bytes": len(ZIP)}
    assert sorted(p.name for p in tmp_path.iterdir()) == [SERVER_NAME]
    assert appliance.requests == [{"path": ROUTE, "auth": f"Bearer {TOKEN}", "body": b"{}"}]


def test_falls_back_to_case_id_zip_without_a_file_name(cli, appliance, tmp_path, capsys) -> None:
    appliance.answer = (200, {"Content-Type": "application/zip"}, ZIP)
    assert _export(cli, appliance) == 0
    saved = (tmp_path / f"case-{CASE_ID}.zip").resolve()
    assert saved.read_bytes() == ZIP
    assert _printed(capsys) == {"saved_to": str(saved), "bytes": len(ZIP)}
    assert sorted(p.name for p in tmp_path.iterdir()) == [f"case-{CASE_ID}.zip"]


@pytest.mark.parametrize("flag", ["--output", "-o"])
def test_output_option_wins_over_the_sent_name(cli, appliance, tmp_path, capsys, flag: str) -> None:
    target = tmp_path / "evidence" / "this-case.zip"
    assert _export(cli, appliance, flag, str(target)) == 0
    assert target.read_bytes() == ZIP
    assert not (tmp_path / SERVER_NAME).exists()
    assert _printed(capsys) == {"saved_to": str(target.resolve()), "bytes": len(ZIP)}


@pytest.mark.parametrize(
    ("code", "detail"),
    [(403, "admin role required"), (404, "case_not_found"), (503, "export_failed:disk full")],
)
def test_a_refusal_exits_non_zero_and_saves_nothing(cli, appliance, tmp_path, capsys, code: int, detail: str) -> None:
    appliance.answer = (code, {"Content-Type": "application/json"}, json.dumps({"detail": detail}).encode())
    assert _export(cli, appliance) == 1
    assert list(tmp_path.iterdir()) == []
    assert _printed(capsys) == {"detail": detail}


def test_export_still_needs_confirm(cli, appliance, tmp_path) -> None:
    assert _export(cli, appliance, confirm=False) == 2
    assert appliance.requests == []
    assert list(tmp_path.iterdir()) == []
