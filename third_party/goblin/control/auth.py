"""Operator and hop bearer tokens. File/env secrets, mode 600 on the VM."""

from __future__ import annotations

import secrets

from fastapi import HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials

from .settings import Settings

OPERATOR = "operator"
HOP = "hop"


def _token_eq(got: str, want: str) -> bool:
    if not want:
        return False
    a = got.encode("utf-8")
    b = want.encode("utf-8")
    if len(a) != len(b):
        secrets.compare_digest(a, a)
        return False
    return secrets.compare_digest(a, b)


def check_principal(
    settings: Settings,
    creds: HTTPAuthorizationCredentials | None,
    *,
    allow_operator: bool = True,
) -> str:
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="token required")
    got = creds.credentials or ""
    if _token_eq(got, settings.goblin_operator_token):
        if not allow_operator:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="operator token not accepted on HTTP; use HTTPS via the front proxy",
            )
        return OPERATOR
    if _token_eq(got, settings.goblin_hop_token):
        return HOP
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid token")


def check_token(settings: Settings, creds: HTTPAuthorizationCredentials | None) -> str:
    principal = check_principal(settings, creds)
    if principal != OPERATOR:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="operator token required")
    return OPERATOR
