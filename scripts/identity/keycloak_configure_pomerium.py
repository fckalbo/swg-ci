#!/usr/bin/env python3
"""Idempotent Keycloak confidential client for Pomerium (M2 PR8).

Creates/updates client ``pomerium`` in realm ``ai-swg`` and writes the client
secret to ``config/pomerium/oidc-client-secret`` (lab path).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _write_owner_only(path: Path, text: str) -> None:
    """Secret file owner-only (0600) from the first byte: mkstemp in the same dir, fsync, atomic rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def _req(url: str, method: str = "GET", token: str | None = None, data: dict | None = None):
    body = None if data is None else json.dumps(data).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def master_token(base: str, user: str, password: str) -> str:
    form = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": user,
            "password": password,
        }
    ).encode()
    req = urllib.request.Request(
        f"{base}/realms/master/protocol/openid-connect/token",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode())["access_token"]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--base-url",
        default=os.environ.get("KEYCLOAK_URL", "http://127.0.0.1:8090"),
    )
    p.add_argument("--master-user", default=os.environ.get("KEYCLOAK_ADMIN_USER", "admin"))
    p.add_argument(
        "--master-password",
        default=os.environ.get("KEYCLOAK_MASTER_PASSWORD")
        or os.environ.get("KEYCLOAK_ADMIN_PASSWORD", ""),
    )
    p.add_argument("--realm", default="ai-swg")
    p.add_argument("--client-id", default="pomerium")
    p.add_argument(
        "--data-ip",
        default=os.environ.get("SWG_DATA_IP", "192.168.122.79"),
        help="DATA plane IP for Pomerium redirect URIs",
    )
    p.add_argument(
        "--secret-file",
        default=str(ROOT / "config" / "pomerium" / "oidc-client-secret"),
    )
    args = p.parse_args()
    if not args.master_password:
        p.error("--master-password or KEYCLOAK_ADMIN_PASSWORD required")

    base = args.base_url.rstrip("/")
    token = master_token(base, args.master_user, args.master_password)
    admin_api = f"{base}/admin/realms/{args.realm}"
    data_ip = args.data_ip.strip() or "192.168.122.79"
    # Hostname-split (preferred): ztna-auth.lab vs ztna-app.lab on :8445.
    # Port-split leftovers (:8446) kept so older lab clients still work.
    auth_host = (os.environ.get("POMERIUM_AUTH_HOST") or "ztna-auth.lab").strip()
    app_host = (os.environ.get("POMERIUM_APP_HOST") or "ztna-app.lab").strip()
    auth_port = (os.environ.get("POMERIUM_AUTH_PORT") or "8445").strip() or "8445"
    app_port = (os.environ.get("POMERIUM_APP_PORT") or "8445").strip() or "8445"
    legacy_auth_port = (os.environ.get("POMERIUM_LEGACY_AUTH_PORT") or "8446").strip() or "8446"
    hosts_ports = [
        (auth_host, auth_port),
        (app_host, app_port),
        (data_ip, auth_port),
        (data_ip, app_port),
        (data_ip, legacy_auth_port),
        ("127.0.0.1", auth_port),
        ("127.0.0.1", app_port),
        ("127.0.0.1", legacy_auth_port),
    ]
    redirect_uris: list[str] = []
    web_origins: list[str] = []
    for host, port in hosts_ports:
        redirect_uris.append(f"https://{host}:{port}/*")
        redirect_uris.append(f"https://{host}:{port}/oauth2/callback")
        web_origins.append(f"https://{host}:{port}")
    # de-dupe preserve order
    redirect_uris = list(dict.fromkeys(redirect_uris))
    web_origins = list(dict.fromkeys(web_origins))

    q = urllib.parse.urlencode({"clientId": args.client_id})
    code, raw = _req(f"{admin_api}/clients?{q}", "GET", token=token)
    if code != 200:
        print(f"List clients failed: HTTP {code} {raw}", file=sys.stderr)
        return 1
    existing = json.loads(raw) if raw.strip() else []

    client_rep = {
        "clientId": args.client_id,
        "name": "Amastan Pomerium ZTNA",
        "enabled": True,
        "publicClient": False,
        "secret": secrets.token_urlsafe(32),
        "protocol": "openid-connect",
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        "redirectUris": redirect_uris,
        "webOrigins": web_origins,
        "attributes": {"post.logout.redirect.uris": "+"},
    }

    if existing:
        cid = existing[0]["id"]
        # Keep existing secret if present; fetch it.
        code_s, raw_s = _req(f"{admin_api}/clients/{cid}/client-secret", "GET", token=token)
        secret = ""
        if code_s == 200:
            secret = (json.loads(raw_s).get("value") or "").strip()
        if not secret:
            code_r, raw_r = _req(
                f"{admin_api}/clients/{cid}/client-secret", "POST", token=token, data={}
            )
            if code_r not in (200, 201):
                print(f"Regenerate secret failed: HTTP {code_r} {raw_r}", file=sys.stderr)
                return 1
            secret = (json.loads(raw_r).get("value") or "").strip()
        merged = {**existing[0]}
        for k, v in client_rep.items():
            if k == "secret":
                continue
            merged[k] = v
        code2, raw2 = _req(f"{admin_api}/clients/{cid}", "PUT", token=token, data=merged)
        if code2 not in (200, 204):
            print(f"Update client failed: HTTP {code2} {raw2}", file=sys.stderr)
            return 1
        print(f"Updated client {args.client_id!r} ({cid})")
    else:
        code2, raw2 = _req(f"{admin_api}/clients", "POST", token=token, data=client_rep)
        if code2 not in (201, 204):
            print(f"Create client failed: HTTP {code2} {raw2}", file=sys.stderr)
            return 1
        secret = client_rep["secret"]
        print(f"Created client {args.client_id!r}")

    secret_path = Path(args.secret_file)
    _write_owner_only(secret_path, secret + "\n")
    # Keep per-box secrets dir in sync when present (ensure-pomerium-secrets layout).
    secrets_dir = Path(
        os.environ.get("POMERIUM_SECRETS_DIR")
        or (ROOT / "config" / "pomerium" / "secrets")
    )
    if secrets_dir.is_dir() or secret_path.name == "oidc-client-secret":
        secrets_dir.mkdir(parents=True, exist_ok=True)
        mirrored = secrets_dir / "oidc_client_secret"
        _write_owner_only(mirrored, secret + "\n")
    print(f"Wrote OIDC client secret → {secret_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
