"""Farm session snapshot/scrub for appliance-sim (secrets stay off argv)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import httpx


def _parse_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        out[key.strip()] = val.strip().strip('"').strip("'")
    return out


def _farm_https_port(env: dict[str, str]) -> int:
    if env.get("GOBLIN_PUBLIC_PORT"):
        return int(env["GOBLIN_PUBLIC_PORT"])
    if env.get("GOBLIN_HTTPS_PORT"):
        return int(env["GOBLIN_HTTPS_PORT"])
    return 443


def _tls_verify(env: dict[str, str], repo_root: Path) -> str | bool:
    raw = (env.get("GOBLIN_TLS_CA") or env.get("GOBLIN_TLS_CERT") or "").strip()
    if not raw:
        deploy_ca = repo_root / "deploy" / "ca.crt"
        if deploy_ca.is_file():
            return str(deploy_ca)
        raise RuntimeError("GOBLIN_TLS_CA or GOBLIN_TLS_CERT required in farm env for HTTPS verify")
    path = Path(raw)
    if path.is_file():
        return str(path)
    alt = repo_root / raw
    if alt.is_file():
        return str(alt)
    raise RuntimeError(f"farm TLS CA path not found: {raw!r}")


def _farm_client(env: dict[str, str], data_ip: str, repo_root: Path) -> tuple[httpx.Client, str]:
    token = (env.get("GOBLIN_OPERATOR_TOKEN") or "").strip()
    if len(token) < 8:
        raise RuntimeError("GOBLIN_OPERATOR_TOKEN missing or too short in farm env")
    port = _farm_https_port(env)
    verify = _tls_verify(env, repo_root)
    base = f"https://{data_ip.strip()}:{port}"
    client = httpx.Client(
        base_url=base,
        verify=verify,
        timeout=30.0,
        headers={"Authorization": f"Bearer {token}"},
    )
    return client, base


def snapshot_farm_sessions(*, env_file: Path, data_ip: str, out_path: Path, repo_root: Path) -> dict[str, Any]:
    env = _parse_env_file(env_file)
    try:
        with _farm_client(env, data_ip, repo_root)[0] as client:
            r = client.get("/v1/sessions")
            r.raise_for_status()
            body = r.json()
    except Exception as exc:
        return {"ok": False, "error": str(exc), "ids": []}
    ids = [str(row.get("id") or "") for row in (body.get("sessions") or []) if row.get("id")]
    return {"ok": True, "error": "", "ids": ids}


def scrub_farm_sessions(
    *, env_file: Path, data_ip: str, snapshot_path: Path, repo_root: Path
) -> dict[str, Any]:
    if not snapshot_path.is_file():
        return {"ok": False, "scrubbed": False, "error": "missing snapshot file", "leftover": []}
    try:
        snap = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {"ok": False, "scrubbed": False, "error": f"invalid snapshot json: {exc}", "leftover": []}
    if not snap.get("ok"):
        return {
            "ok": False,
            "scrubbed": False,
            "error": str(snap.get("error") or "snapshot not ok"),
            "leftover": [],
        }
    before = {str(x) for x in (snap.get("ids") or []) if x}
    env = _parse_env_file(env_file)
    try:
        with _farm_client(env, data_ip, repo_root)[0] as client:
            r = client.get("/v1/sessions")
            r.raise_for_status()
            body = r.json()
            now = {str(row.get("id") or "") for row in (body.get("sessions") or []) if row.get("id")}
            for sid in sorted(now - before):
                dr = client.delete(f"/v1/sessions/{sid}")
                if dr.status_code not in (200, 204, 404):
                    raise RuntimeError(f"DELETE {sid} -> {dr.status_code}")
            r2 = client.get("/v1/sessions")
            r2.raise_for_status()
            body2 = r2.json()
            after = {str(row.get("id") or "") for row in (body2.get("sessions") or []) if row.get("id")}
    except Exception as exc:
        return {"ok": False, "scrubbed": False, "error": str(exc), "leftover": []}
    leftover = sorted(after - before)
    return {"ok": not leftover, "scrubbed": True, "error": "", "leftover": leftover}


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    snap = sub.add_parser("snapshot", help="write farm session id snapshot JSON")
    snap.add_argument("--env-file", type=Path, required=True)
    snap.add_argument("--data-ip", required=True)
    snap.add_argument("--out", type=Path, required=True)
    scrub = sub.add_parser("scrub", help="delete farm sessions not in snapshot")
    scrub.add_argument("--env-file", type=Path, required=True)
    scrub.add_argument("--data-ip", required=True)
    scrub.add_argument("--snapshot", type=Path, required=True)
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[1]
    if args.cmd == "snapshot":
        result = snapshot_farm_sessions(
            env_file=args.env_file,
            data_ip=args.data_ip,
            out_path=args.out,
            repo_root=repo_root,
        )
        args.out.write_text(json.dumps(result) + "\n", encoding="utf-8")
        return 0 if result.get("ok") else 1
    result = scrub_farm_sessions(
        env_file=args.env_file,
        data_ip=args.data_ip,
        snapshot_path=args.snapshot,
        repo_root=repo_root,
    )
    print(json.dumps(result))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())