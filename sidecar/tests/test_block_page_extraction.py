"""W2-C extraction for W2-P: the block and license pages live in ``sidecar/app/block_page.py``.

``classifier_io`` (and the ``classifier`` facade the policy service uses) re-export the names, and the
output is byte-for-byte what ``classifier_io`` rendered before the move: the golden file was written
from the pre-move code (W2-C's first commit). The CSRF value and the appeal token are stubbed so the
pages are deterministic; the stub records which tenant, user and URL the token was bound to.

A deliberate change to the pages (W2-P) regenerates the golden: run this file once with
``AMASTAN_WRITE_BLOCK_PAGE_GOLDEN=1`` (that run fails on purpose), review the diff, commit it.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from sidecar.app import classifier_io, config
from sidecar.app.auth import Identity

GOLDEN = Path(__file__).resolve().parent / "fixtures" / "block_page_golden.json"
MOVED = ("build_block_page_html", "build_license_fault_page_html", "_appeal_identity_for_block", "_block_payload")

URLS = {
    "plain": "https://blocked.example/path?q=1&r=2",
    "hostile": "https://evil.example/?q=\"><script>alert(1)</script>&x='y'",
}


def _stub_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    fn_globals = classifier_io.build_block_page_html.__globals__
    monkeypatch.setitem(fn_globals, "generate_csrf_token", lambda: "CSRF-FIXED")
    monkeypatch.setitem(
        fn_globals,
        "issue_appeal_token",
        lambda *, tenant_id, user_id, url, csrf_token: f"APPEAL[{tenant_id}|{user_id}|{url}|{csrf_token}]",
    )


def _render(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    from sidecar.app.jwt_tokens import issue_access_token

    _stub_tokens(monkeypatch)
    bob = issue_access_token(sub="bob", tenant_id="t-acme", roles=[], audience=config.JWT_AUDIENCE_CLASSIFY)
    wasm = issue_access_token(sub="envoy-wasm", tenant_id="global", roles=[], audience=config.JWT_AUDIENCE_CLASSIFY)
    out: dict[str, Any] = {}

    for base in ("", "https://gw.example.test/"):
        monkeypatch.setattr(config, "APPEAL_BASE_URL", base)
        for url_name, url in URLS.items():
            key = f"block|{base or 'no-base'}|{url_name}|default"
            out[key] = classifier_io.build_block_page_html(
                url,
                "t-acme",
                "alice",
                "",
                decided_by="block_list",
                request_id="golden-ref-001",
            )
    out["block|hostile-identity"] = classifier_io.build_block_page_html(
        URLS["plain"], "t<script>", 'user&"', "", request_id="golden-ref-002"
    )
    out["block|empty-identity"] = classifier_io.build_block_page_html(
        URLS["plain"], "", "", "", request_id="golden-ref-003"
    )

    out["license|defaults"] = classifier_io.build_license_fault_page_html(code="")
    out["license|full"] = classifier_io.build_license_fault_page_html(
        code="LICENSE_EXPIRED", message="Expired & <b>late</b>", required_feature="EMAIL_FILTERING", gateway_id="gw-01"
    )
    out["license|hostile"] = classifier_io.build_license_fault_page_html(
        code='MISSING"><script>', message='No license & "bad"', required_feature="<x>", gateway_id="'g'"
    )

    who = {
        "alice": (Identity(tenant_id="t-acme", user_id="alice", claims={}), None),
        "blank": (Identity(tenant_id=" ", user_id="", claims={}), None),
        "wasm-no-token": (Identity(tenant_id="global", user_id="envoy-wasm", claims={}), None),
        "wasm-bob": (Identity(tenant_id="global", user_id="envoy-wasm", claims={}), bob),
        "wasm-bearer-bob": (Identity(tenant_id="global", user_id="envoy-wasm", claims={}), f"Bearer {bob}"),
        "wasm-wasm-token": (Identity(tenant_id="global", user_id="envoy-wasm", claims={}), wasm),
        "wasm-garbage": (Identity(tenant_id="t-acme", user_id="envoy-wasm", claims={}), "not-a-jwt"),
    }
    for name, (identity, jwt_raw) in who.items():
        out[f"identity|{name}"] = list(classifier_io._appeal_identity_for_block(identity, jwt_raw))
        payload = classifier_io._block_payload(
            {"verdict": "block", "score": 1.0, "reason": "blocklisted", "request_id": f"pay-{name}"},
            url=URLS["plain"],
            identity=identity,
            jwt_raw=jwt_raw,
        )
        bh = payload.get("block_html") or ""
        payload["block_html"] = re.sub(
            r'<code class="ref" id="bp-ref">[^<]+</code>',
            '<code class="ref" id="bp-ref">REF-STABLE</code>',
            bh,
        )
        out[f"payload|{name}"] = payload
    return out


def test_block_and_license_pages_are_byte_identical_to_the_golden(monkeypatch: pytest.MonkeyPatch, jwt_key_paths) -> None:
    rendered = _render(monkeypatch)
    if os.environ.get("AMASTAN_WRITE_BLOCK_PAGE_GOLDEN") == "1":
        GOLDEN.write_text(json.dumps(rendered, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        pytest.fail(f"golden written to {GOLDEN}; unset AMASTAN_WRITE_BLOCK_PAGE_GOLDEN and run again")
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert list(rendered) == list(golden)
    for key, value in golden.items():
        if isinstance(value, dict):
            assert list(rendered[key].items()) == list(value.items()), key
        else:
            assert rendered[key] == value, key


def test_block_page_module_owns_the_pages_and_callers_keep_their_imports() -> None:
    from sidecar.app import block_page, classifier

    for name in MOVED:
        fn = getattr(block_page, name)
        assert fn.__module__ == "sidecar.app.block_page", name
        assert getattr(classifier_io, name) is fn, name
        assert getattr(classifier, name) is fn, name