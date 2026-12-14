#!/usr/bin/env python3
"""Mint admin-api JWTs for Playwright RBAC E2E (stdout JSON)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Prefer committed RSA example keys when gitignored private.pem is absent.
_example_priv = ROOT / "config" / "jwt" / "private.pem.example"
if _example_priv.is_file() and not os.getenv("JWT_PRIVATE_KEY_PATH"):
    os.environ["JWT_PRIVATE_KEY_PATH"] = str(_example_priv)

from sidecar.app.jwt_tokens import issue_access_token  # noqa: E402


def main() -> int:
    tenant = (os.getenv("E2E_TENANT_ID") or "global").strip() or "global"
    tokens = {
        "auditor": issue_access_token(sub="e2e-auditor", tenant_id=tenant, roles=["auditor"]),
        "policy_editor": issue_access_token(
            sub="e2e-policy-editor", tenant_id=tenant, roles=["policy_editor"]
        ),
        "admin": issue_access_token(sub="e2e-admin", tenant_id=tenant, roles=["admin"]),
    }
    print(json.dumps(tokens))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
