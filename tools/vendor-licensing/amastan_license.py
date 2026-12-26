#!/usr/bin/env python3
"""Amastan vendor licence tool — runs on the founder's OFFLINE machine only (never on an appliance).

  mint    sign one SWG-LIC-v2 token and append it to the ledger (append-only JSONL)
  report  turn the ledger into one local HTML page: every licence, expiring soon, by customer

Usage:
  amastan_license.py mint --key /secure/vendor_ed25519.pem --ledger /secure/ledger.jsonl \\
      --customer "Societe Example SARL" --customer-id cus-0001 --pack business-100 \\
      [--months 12] [--dlp] [--outside] [--genai] [--seats N] [--deployment-id dep-...] \\
      [--order-ref PO-123] [--renew-of lic-...] [--trial] [--kid amastan-2026-1]
  amastan_license.py report --ledger /secure/ledger.jsonl --out licences.html
  amastan_license.py verify-usage --ledger /secure/ledger.jsonl --report usage-report.json

Bind to one appliance with --request activation-request.json (Admin UI > Licence > Download
activation request, i.e. GET /admin/license/request): the licence then only activates on that box,
and the box public key is kept in the ledger to verify that box's signed usage reports later.

Community Standard factory tokens are not bound to a box (O1). Community Lite needs no token.

Payload fields match sidecar/app/licensing/schema.py:LicensePayload. Extra fields (customer_id,
order_ref) are inside the signed payload; appliances verify the raw payload, then ignore fields
they do not know (founder pack doc 15, L1).
"""

from __future__ import annotations

import argparse
import base64
import html
import json
import secrets
import sys
import time
from collections import defaultdict
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

TOKEN_PREFIX = "SWG-LIC-v2"
DAY = 86400
GRACE_DAYS = 30

# doc 24 §5 — pack slug: (max_users, pack_type, base features)
# W7 AS-1: endpoint_activity is in every pack (EDITION PRINCIPLE, CTO Q2 (a)).
_PACKS_CORE: dict[str, tuple[int, str, list[str]]] = {
    "community-lite": (25, "community_lite", ["category_blocking", "endpoint_activity"]),
    "community-standard": (
        25,
        "community_standard",
        [
            "category_blocking",
            "email_filtering",
            "dlp_scanning",
            "dlp_endpoint_visibility",
            "shadow_it_analytics",
            "genai_usage_report",
            "endpoint_activity",
        ],
    ),
    "business-50": (50, "business", ["category_blocking", "email_filtering", "endpoint_activity"]),
    "business-100": (100, "business", ["category_blocking", "email_filtering", "endpoint_activity"]),
    "company-300": (300, "company", ["category_blocking", "email_filtering", "endpoint_activity"]),
    "company-500": (500, "company", ["category_blocking", "email_filtering", "endpoint_activity"]),
    "company-1000": (1000, "company", ["category_blocking", "email_filtering", "endpoint_activity"]),
}
# One-release aliases (legacy doc 05 names).
PACKS: dict[str, tuple[int, str, list[str]]] = {
    **_PACKS_CORE,
    "community-25": _PACKS_CORE["community-lite"],
}
ADDONS = {
    "dlp": ["dlp_scanning", "dlp_endpoint_visibility"],
    "outside": ["shadow_it_analytics"],
    "genai": ["genai_usage_report"],  # X7 gen-AI usage report add-on
}

_UNBOUND_PACKS = frozenset({"community-lite", "community-standard", "community-25"})


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _canonical(payload: dict) -> bytes:
    # Must match sidecar/app/licensing/verify.py:_canonical_payload_bytes
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_payload(args: argparse.Namespace, *, now: int) -> dict:
    max_users, pack_type, features = PACKS[args.pack]
    features = list(features)
    if args.dlp:
        features += ADDONS["dlp"]
    if args.outside:
        features += ADDONS["outside"]
    if getattr(args, "genai", False):
        features += ADDONS["genai"]
    seats = args.seats or max_users
    start = args.start or now
    expires = start + args.months * 30 * DAY
    if pack_type == "community_standard":
        # Image factory token: long-lived, not seat-bound to a customer contract end date.
        expires = start + 365 * 20 * DAY
    payload = {
        "lic_id": args.renew_of or f"lic-{args.customer_id}-{secrets.token_hex(3)}",
        "deployment_id": args.deployment_id,
        "customer_name": args.customer,
        "customer_id": args.customer_id,
        "tenant_id": "global",
        "issued_at": now,
        "expires_at": expires,
        "grace_until": expires + GRACE_DAYS * DAY,
        "max_users": seats,
        "max_tenants": 1,
        "max_endpoints": seats,
        "enabled_features": sorted(set(features)),
        "pack_type": pack_type,
        "trial": bool(args.trial),
        "issuer": "amastan-vendor",
        "jti": f"jti-{secrets.token_hex(8)}",
    }
    if args.order_ref:
        payload["order_ref"] = args.order_ref
    return payload


def sign(payload: dict, *, key_pem: bytes, kid: str) -> str:
    key = load_pem_private_key(key_pem, password=None)
    header = {"alg": "Ed25519", "typ": "SWG-LIC", "kid": kid}
    body = _canonical(payload)
    sig = key.sign(body)
    # Self-check before anything reaches the ledger or the customer.
    key.public_key().verify(sig, body)
    return ".".join([TOKEN_PREFIX, _b64(json.dumps(header, sort_keys=True).encode()), _b64(body), _b64(sig)])


def _load_request(path: Path) -> dict:
    req = json.loads(path.read_text(encoding="utf-8"))
    if not str(req.get("deployment_id") or "").startswith("dep-") or "BEGIN PUBLIC KEY" not in str(
        req.get("box_public_key_pem") or ""
    ):
        raise SystemExit(f"ERROR: {path} is not an activation request (deployment_id / box key missing)")
    return req


def cmd_mint(args: argparse.Namespace) -> int:
    if args.pack in _UNBOUND_PACKS and args.request:
        print("ERROR: community packs are not bound to an appliance; omit --request", file=sys.stderr)
        return 2
    request = _load_request(args.request) if args.request else None
    if request is not None:
        if args.deployment_id not in ("default", request["deployment_id"]):
            print("ERROR: --deployment-id disagrees with --request", file=sys.stderr)
            return 2
        args.deployment_id = request["deployment_id"]
    elif args.pack in _UNBOUND_PACKS:
        args.deployment_id = "default"
    elif args.deployment_id == "default" and not args.trial:
        print("WARN: unbound paid licence (no --request): sealed customer images refuse it", file=sys.stderr)
    if args.kid == "lab":
        print("ERROR: kid=lab is the lab key; customer licences use the vendor kid", file=sys.stderr)
        return 2
    if args.seats is not None and args.seats < 1:
        print("ERROR: --seats must be >= 1", file=sys.stderr)
        return 2
    max_pack, _ptype, _ = PACKS[args.pack]
    if _ptype == "community_standard" and (args.seats or max_pack) > 25:
        print("ERROR: Community Standard allows at most 25 seats (O1)", file=sys.stderr)
        return 2
    now = int(time.time())
    payload = build_payload(args, now=now)
    token = sign(payload, key_pem=args.key.read_bytes(), kid=args.kid)
    args.ledger.parent.mkdir(parents=True, exist_ok=True)
    with args.ledger.open("a", encoding="utf-8") as fh:
        row = {"minted_at": now, "kid": args.kid, "payload": payload}
        if request is not None:
            row["box_public_key_pem"] = request["box_public_key_pem"]
        fh.write(json.dumps(row, sort_keys=True) + "\n")
    print(token)
    return 0


def _load_ledger(path: Path) -> list[dict]:
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            print(f"WARN: ledger line {n} is not JSON; skipped", file=sys.stderr)
    return rows


def _status(p: dict, now: int, superseded: set[str]) -> str:
    if p["jti"] in superseded:
        return "Superseded"
    if now < p["expires_at"]:
        return "Trial" if p.get("trial") else "Active"
    if now < (p.get("grace_until") or p["expires_at"]):
        return "Grace"
    return "Expired"


def cmd_report(args: argparse.Namespace) -> int:
    now = int(time.time())
    rows = _load_ledger(args.ledger)
    # Newest mint per lic_id wins; older mints of the same lic_id are superseded (renewal / upgrade).
    latest: dict[str, dict] = {}
    for r in rows:
        p = r["payload"]
        if p["lic_id"] not in latest or r["minted_at"] >= latest[p["lic_id"]]["minted_at"]:
            latest[p["lic_id"]] = r
    superseded = {r["payload"]["jti"] for r in rows} - {r["payload"]["jti"] for r in latest.values()}

    def day(ts: int) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(ts))

    def tr(r: dict, status: str) -> str:
        p = r["payload"]
        left = (p["expires_at"] - now) // DAY
        cells = [
            p.get("customer_name", ""), p.get("customer_id", ""), p["lic_id"], p.get("deployment_id", ""),
            p.get("pack_type", ""), str(p.get("max_users", "")), ", ".join(p.get("enabled_features", [])),
            day(p["expires_at"]), str(left), status, p.get("order_ref", ""), r.get("kid", ""),
        ]
        return "<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in cells) + "</tr>"

    head = ("<tr>" + "".join(f"<th>{h}</th>" for h in (
        "Customer", "Customer id", "Licence", "Box", "Pack", "Seats", "Features",
        "Expires", "Days left", "Status", "Order ref", "Key id")) + "</tr>")
    current = sorted(latest.values(), key=lambda r: r["payload"]["expires_at"])
    expiring = [r for r in current if 0 <= r["payload"]["expires_at"] - now <= 90 * DAY
                or _status(r["payload"], now, superseded) == "Grace"]
    by_customer: dict[str, list[dict]] = defaultdict(list)
    for r in sorted(rows, key=lambda r: r["minted_at"]):
        by_customer[r["payload"].get("customer_name", "?")].append(r)

    parts = [
        "<!doctype html><meta charset=utf-8><title>Amastan licences</title>",
        "<style>body{font:14px system-ui;margin:24px}table{border-collapse:collapse;margin:8px 0 24px}"
        "td,th{border:1px solid #ccc;padding:4px 8px;text-align:left}th{background:#f3f3f3}</style>",
        f"<h1>Amastan licences</h1><p>Generated {day(now)} from {html.escape(str(args.ledger))} "
        f"— {len(rows)} mints, {len(latest)} licences.</p>",
        "<h2>Expiring within 90 days or in grace</h2><table>", head,
        *(tr(r, _status(r["payload"], now, superseded)) for r in expiring), "</table>",
        "<h2>All current licences</h2><table>", head,
        *(tr(r, _status(r["payload"], now, superseded)) for r in current), "</table>",
        "<h2>History by customer</h2>",
    ]
    for cust, rs in by_customer.items():
        parts += [f"<h3>{html.escape(cust)}</h3><table>", head,
                  *(tr(r, _status(r["payload"], now, superseded)) for r in rs), "</table>"]
    args.out.write_text("\n".join(parts), encoding="utf-8")
    print(f"wrote {args.out} ({len(latest)} licences, {len(expiring)} expiring/grace)")
    return 0


def cmd_verify_usage(args: argparse.Namespace) -> int:
    """Check a box-signed usage report against the box key recorded in the ledger at mint time."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    doc = json.loads(args.report.read_text(encoding="utf-8"))
    report = doc.get("report") or {}
    dep = str(report.get("deployment_id") or "")
    rows = [r for r in _load_ledger(args.ledger) if r["payload"].get("deployment_id") == dep]
    keys = [r["box_public_key_pem"] for r in rows if r.get("box_public_key_pem")]
    if not keys:
        print(f"FAIL: no ledger licence with a recorded box key for {dep or '<none>'}")
        return 1
    # Trust the key recorded from the activation request, never the key carried by the report.
    body = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = base64.urlsafe_b64decode(str(doc.get("signature_b64") or "") + "=" * (-len(str(doc.get("signature_b64") or "")) % 4))
    try:
        load_pem_public_key(keys[-1].encode("utf-8")).verify(sig, body)
    except (InvalidSignature, ValueError):
        print(f"FAIL: signature does not match the box key recorded for {dep}")
        return 1
    latest = max(rows, key=lambda r: r["minted_at"])["payload"]
    seats = ((report.get("utilization") or {}).get("named_seats") or {})
    used, bought = seats.get("active"), latest.get("max_users")
    when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(int(report.get("reported_at") or 0)))
    print(f"OK: report from {dep} signed by its box key ({when} UTC)")
    print(f"    licence {report.get('lic_id')} status {report.get('status')}; seats used {used} / bought {bought}")
    if isinstance(used, int) and isinstance(bought, int) and used > bought:
        print(f"    OVER-USE: {used - bought} seat(s) above the licence (true-up)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    m = sub.add_parser("mint", help="sign one licence and append it to the ledger")
    m.add_argument("--key", required=True, type=Path)
    m.add_argument("--kid", default="amastan-2026-1")
    m.add_argument("--ledger", required=True, type=Path)
    m.add_argument("--customer", required=True)
    m.add_argument("--customer-id", required=True)
    m.add_argument("--pack", required=True, choices=sorted(PACKS))
    m.add_argument("--seats", type=int, help="override pack seat count (true-up)")
    m.add_argument("--months", type=int, default=12)
    m.add_argument("--start", type=int, help="unix start (renewals: old expires_at)")
    m.add_argument("--dlp", action="store_true")
    m.add_argument("--outside", action="store_true")
    m.add_argument("--genai", action="store_true", help="gen-AI usage report add-on (X7)")
    m.add_argument("--trial", action="store_true")
    m.add_argument("--deployment-id", default="default")
    m.add_argument("--order-ref", default="")
    m.add_argument("--renew-of", default="", help="previous lic_id (keeps lic_id stable)")
    m.add_argument("--request", type=Path, help="activation request JSON from the appliance (binds the licence)")
    m.set_defaults(func=cmd_mint)

    v = sub.add_parser("verify-usage", help="verify a box-signed usage report against the ledger")
    v.add_argument("--ledger", required=True, type=Path)
    v.add_argument("--report", required=True, type=Path)
    v.set_defaults(func=cmd_verify_usage)

    r = sub.add_parser("report", help="write an HTML page of every licence from the ledger")
    r.add_argument("--ledger", required=True, type=Path)
    r.add_argument("--out", type=Path, default=Path("licences.html"))
    r.set_defaults(func=cmd_report)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
