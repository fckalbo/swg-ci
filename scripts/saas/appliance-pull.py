#!/usr/bin/env python3
"""Customer-initiated SaaS pull (license, CRL, artifacts). Not a heartbeat.

Run on the appliance when the operator asks. Do not schedule this (opt-in
phone-home is v2). Never POST classify, URL, DLP, or directory paths.
Never use the appliance lab address as the SaaS URL.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LAB = "192.168.122.79"
FORBIDDEN_PATHS = (
    "/classify",
    "/url",
    "/domain",
    "/dlp",
    "/rbi",
    "/ldap",
    "/prompt",
    "/completion",
    "/pcap",
    "/mongo/dump",
    "/browsing-history",
    "/employee-directory",
    "/users/sync",
)
LICENSE_HEADER = "X-Amastan-License"
PULL_TOKEN_HEADER = "X-Amastan-Pull-Token"
TIMESTAMP_HEADER = "X-Amastan-Timestamp"


def die(message: str, code: int = 2) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


def refuse_lab(url: str) -> None:
    if LAB in url:
        die(f"refusing appliance lab {LAB} as SaaS URL")


def refuse_forbidden(path: str) -> None:
    lowered = path.lower()
    for item in FORBIDDEN_PATHS:
        if item in lowered:
            die(f"refusing forbidden path {path}")


def request(
    base: str,
    path: str,
    *,
    method: str = "GET",
    token: str | None,
    license_jwt: str | None,
    timestamp: bool,
    body: dict | None = None,
) -> object:
    refuse_lab(base)
    refuse_forbidden(path)
    url = urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))
    headers = {"Accept": "application/json"}
    if timestamp:
        headers[TIMESTAMP_HEADER] = str(int(time.time()))
    if token:
        headers[PULL_TOKEN_HEADER] = token
    if license_jwt:
        headers[LICENSE_HEADER] = license_jwt
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        die(f"{method} {path} -> {exc.code} {detail}", 1)
    except urllib.error.URLError as exc:
        die(f"{method} {path} failed: {exc.reason}", 1)
    if not raw:
        return {}
    return json.loads(raw.decode("utf-8"))


def write_json(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base",
        default=os.environ.get("AMASTAN_SAAS_URL", "http://saas.localhost:8088"),
        help="SaaS origin (unprefixed /appliance-pull on the saas host)",
    )
    parser.add_argument("--pull-token", default=os.environ.get("AMASTAN_PULL_TOKEN", ""))
    parser.add_argument("--license-jwt", default=os.environ.get("AMASTAN_LICENSE_JWT", ""))
    parser.add_argument(
        "--out",
        default=os.environ.get("AMASTAN_PULL_DIR", "./var/amastan-pull"),
        help="Directory for pulled JSON (mode 0700)",
    )
    parser.add_argument("--seats-used", type=int, default=None, help="Optional receipt counts only")
    parser.add_argument("--seats-licensed", type=int, default=None)
    parser.add_argument("--download", metavar="ARTIFACT_ID", help="Mint a pre-signed GET (no classify)")
    args = parser.parse_args()

    token = args.pull_token.strip() or None
    license_jwt = args.license_jwt.strip() or None
    if not token and not license_jwt:
        die("set --pull-token (alp_…) or --license-jwt")
    refuse_lab(args.base)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, stat.S_IRWXU)

    clock = request(
        args.base, "/appliance-pull/clock", token=token, license_jwt=license_jwt, timestamp=False
    )
    write_json(out / "clock.json", clock)
    license_body = request(
        args.base, "/appliance-pull/license", token=token, license_jwt=license_jwt, timestamp=True
    )
    write_json(out / "license.json", license_body)
    crl = request(
        args.base, "/appliance-pull/crl", token=token, license_jwt=license_jwt, timestamp=True
    )
    write_json(out / "crl.json", crl)
    artifacts = request(
        args.base, "/appliance-pull/artifacts", token=token, license_jwt=license_jwt, timestamp=True
    )
    write_json(out / "artifacts.json", artifacts)
    readiness = request(
        args.base,
        "/appliance-pull/artifacts/readiness",
        token=token,
        license_jwt=license_jwt,
        timestamp=True,
    )
    write_json(out / "readiness.json", readiness)

    if args.seats_used is not None:
        receipt = request(
            args.base,
            "/appliance-pull/receipt",
            method="POST",
            token=token,
            license_jwt=license_jwt,
            timestamp=True,
            body={"seatsUsed": args.seats_used, "seatsLicensed": args.seats_licensed},
        )
        write_json(out / "receipt.json", receipt)

    if args.download:
        download = request(
            args.base,
            f"/appliance-pull/artifacts/{args.download}/download",
            method="POST",
            token=token,
            license_jwt=license_jwt,
            timestamp=True,
        )
        write_json(out / "download.json", download)
        url = download.get("url") if isinstance(download, dict) else None
        if isinstance(url, str) and url:
            refuse_lab(url)

    print(f"pulled clock, license, crl, artifacts, readiness into {out}")


if __name__ == "__main__":
    main()
