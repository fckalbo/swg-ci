"""proof33 Lite run 5 / diag16-17: sidecar start-up faults seen on a built appliance.

1. gunicorn_conf.py meant to load the SentenceTransformer once in the master (FA-074, shared by the
   forked workers), but called the coroutine init_sentence_model() without running it: a
   "coroutine ... was never awaited" warning at every start, and every worker loaded its own copy
   (sidecar-a at 1.3 GiB of 1.5 GiB idle with 2 workers).
2. gunicorn 26 opened a control socket at /.gunicorn/gunicorn.ctl; uid 10005 cannot create it
   ("Control server error: [Errno 13] Permission denied" at every start). The sidecar does not use it.
3. Every request without a JSON body logged a full traceback ("Failed to parse request JSON for
   jwt_token"), while the Authorization header path then worked as designed.
"""

from __future__ import annotations

import gc
import importlib
import logging
import runpy
import sys
import types
import warnings
from pathlib import Path

import pytest
from starlette.requests import Request

ROOT = Path(__file__).resolve().parents[2]
SIDECAR = ROOT / "sidecar"


def _load_gunicorn_conf(monkeypatch: pytest.MonkeyPatch, *, eager: str) -> tuple[dict, object, list]:
    """Run sidecar/gunicorn_conf.py as gunicorn does (its 'app' package on sys.path), with the
    SentenceTransformer constructor replaced by a counter. Returns (namespace, ml module, warnings)."""
    monkeypatch.setenv("SENTENCE_MODEL_EAGER", eager)
    # gunicorn_conf imports "app.classifier_ml" (the image's WORKDIR layout). Point that name at the
    # module the tests already load (sidecar.app.classifier_ml) instead of importing the app twice
    # (a second copy would register its Prometheus metrics again).
    ml = importlib.import_module("sidecar.app.classifier_ml")
    pkg = types.ModuleType("app")
    pkg.classifier_ml = ml
    monkeypatch.setitem(sys.modules, "app", pkg)
    monkeypatch.setitem(sys.modules, "app.classifier_ml", ml)
    calls: list[str] = []

    class _FakeModel:
        def __init__(self, name: str) -> None:
            calls.append(name)

    monkeypatch.setattr(ml, "SentenceTransformer", _FakeModel)
    monkeypatch.setattr(ml, "_sentence_model", None)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ns = runpy.run_path(str(SIDECAR / "gunicorn_conf.py"))
        gc.collect()  # an un-awaited coroutine warns when it is collected
    ml.__dict__["_test_calls"] = calls
    return ns, ml, caught


def test_master_preloads_the_sentence_model_once(monkeypatch: pytest.MonkeyPatch) -> None:
    ns, ml, caught = _load_gunicorn_conf(monkeypatch, eager="true")
    assert ns["preload_app"] is True
    assert ml.__dict__["_test_calls"] == ["all-MiniLM-L6-v2"]
    assert ml._sentence_model is not None
    never_awaited = [w for w in caught if "never awaited" in str(w.message)]
    assert never_awaited == []


def test_preload_skipped_when_not_eager(monkeypatch: pytest.MonkeyPatch) -> None:
    _ns, ml, _caught = _load_gunicorn_conf(monkeypatch, eager="false")
    assert ml.__dict__["_test_calls"] == []
    assert ml._sentence_model is None


def test_gunicorn_control_socket_is_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    ns, _ml, _caught = _load_gunicorn_conf(monkeypatch, eager="false")
    assert ns["control_socket_disable"] is True


def _request(body: bytes, headers: list[tuple[bytes, bytes]]) -> Request:
    sent = {"done": False}

    async def receive() -> dict:
        if sent["done"]:
            return {"type": "http.disconnect"}
        sent["done"] = True
        return {"type": "http.request", "body": body, "more_body": False}

    scope = {"type": "http", "method": "POST" if body else "GET", "path": "/x", "headers": headers,
             "query_string": b"", "client": ("203.0.113.7", 1234)}
    return Request(scope, receive)


@pytest.mark.asyncio
async def test_empty_or_non_json_body_logs_no_traceback(monkeypatch: pytest.MonkeyPatch,
                                                        caplog: pytest.LogCaptureFixture) -> None:
    from sidecar.app import auth

    seen: list[str] = []

    def fake_verify(token: str, *a, **k):  # the header token reaches verification as before
        seen.append(token)
        return auth.Identity(tenant_id="global", user_id="u1", claims={}, roles=["admin"])

    monkeypatch.setattr(auth, "_dev_fallback_allowed", lambda: False)
    for name in ("verify_jwt_identity", "_identity_from_jwt", "decode_identity_jwt"):
        if hasattr(auth, name):
            monkeypatch.setattr(auth, name, fake_verify)
    caplog.set_level(logging.DEBUG, logger=auth.logger.name)
    for body in (b"", b"not json", b"\xff\xfe"):
        caplog.clear()
        req = _request(body, [(b"authorization", b"Bearer header.jwt.token")])
        try:
            await auth.get_current_identity(req)
        except Exception:  # noqa: BLE001 - verification internals vary; the log is what is checked
            pass
        bad = [r for r in caplog.records if r.levelno >= logging.WARNING and "jwt_token" in r.getMessage()]
        assert bad == [], f"body {body!r} logged {[r.getMessage() for r in bad]}"
        assert not any(r.exc_info for r in caplog.records if "jwt_token" in r.getMessage())


@pytest.mark.asyncio
async def test_json_body_jwt_token_is_still_read(monkeypatch: pytest.MonkeyPatch) -> None:
    from sidecar.app import auth

    got: list[str] = []
    real_norm = auth._normalize_jwt_string

    def spy(v):
        out = real_norm(v)
        if out:
            got.append(out)
        return out

    monkeypatch.setattr(auth, "_normalize_jwt_string", spy)
    monkeypatch.setattr(auth, "_dev_fallback_allowed", lambda: False)
    req = _request(b'{"jwt_token": "body.jwt.token"}', [(b"content-type", b"application/json")])
    try:
        await auth.get_current_identity(req)
    except Exception:  # noqa: BLE001 - only the token source matters here
        pass
    assert got and got[0] == "body.jwt.token"
