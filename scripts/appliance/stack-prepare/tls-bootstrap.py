#!/usr/bin/env python3
"""amastan-stack-up prepare helper. Runs INSIDE the cert-rotator image (one-off
``compose run``), which carries ``cryptography`` and mounts ./certs at /certs and
./scripts at /scripts. Offline; reuses certmgmt.crypto (the rotator's own issuer).

First boot only, never a rotation (cert-rotator owns renewals):
  - certs/ca.crt + ca.key           Amastan Appliance CA (control-plane / :8443),
                                    created only when BOTH are absent
  - certs/tls-bump/ca.crt + ca.key  Amastan Interception CA (TLS bump / MITM),
                                    minted ONLY in the same boot that mints the
                                    appliance CA (fresh install). If the appliance CA
                                    already exists and the bump pair is absent,
                                    prep_tls_bump_ca restores the legacy shared copy
                                    — this script must not silent-split. Lone bump
                                    files still refuse.
  - certs/server.crt + .key         Envoy TLS leaf (listeners.yaml), created when absent
  - certs/envoy/                    populated by lib-stack-prepare.sh prep_envoy_certs before compose up
  - certs/sidecar-8443.pem          HAProxy :8443 key+chain for the data-plane IP, created
                                    when absent or when --reissue-8443 is passed
A lone ca.crt or ca.key is refused: regenerating a CA that clients may already
trust must be an operator decision (Certificates page), not a side effect of boot.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, "/scripts/runtime")
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "runtime"))

from certmgmt import crypto  # noqa: E402


def fail(msg: str) -> None:
    print(f"tls-bootstrap: {msg}", file=sys.stderr)
    raise SystemExit(1)


def write(path: Path, content: str, mode: int) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def nonempty(path: Path) -> bool:
    return path.is_file() and path.stat().st_size > 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--certs-dir", type=Path, default=Path("/certs"))
    ap.add_argument("--data-ip", required=True)
    ap.add_argument("--mgmt-ip", default="")
    ap.add_argument("--primary", default="swg.local")
    ap.add_argument("--leaf-days", type=int, default=30)
    ap.add_argument("--sidecar-days", type=int, default=365)
    ap.add_argument("--reissue-8443", action="store_true")
    args = ap.parse_args()

    d = args.certs_dir
    d.mkdir(parents=True, exist_ok=True)
    (d / "admin-ui").mkdir(exist_ok=True)
    ca_crt, ca_key = d / "ca.crt", d / "ca.key"
    srv_crt, srv_key = d / "server.crt", d / "server.key"
    pem_8443 = d / "sidecar-8443.pem"

    have_crt, have_key = nonempty(ca_crt), nonempty(ca_key)
    if have_crt != have_key:
        lone = ca_crt if have_crt else ca_key
        fail(f"only {lone.name} exists in certs/ — restore the matching CA file or rotate the CA from Certificates")
    minted_appliance = False
    if not have_crt:
        # W4-CA: new installs mint Amastan Appliance CA (control-plane). Country from
        # Setup (or none) is still applied when present. Keep the box name out of the CN.
        country = (os.environ.get("SWG_CA_COUNTRY") or os.environ.get("SWG_COUNTRY") or "").strip() or None
        cert_pem, key_pem = crypto.generate_ca_pem(
            common_name="Amastan Appliance CA",
            country=country,
        )
        write(ca_key, key_pem, 0o600)
        write(ca_crt, cert_pem, 0o644)
        print("created certs/ca.crt and certs/ca.key")
        minted_appliance = True

    # Wave 2 Q9 / W4-CA round 7: mint Interception CA ONLY in the same boot that mints
    # the appliance CA. An existing appliance CA + empty tls-bump/ must NOT silent-split
    # (enrolled PCs trust the shared root); prep_tls_bump_ca restores the legacy copy.
    bump_dir = d / "tls-bump"
    if bump_dir.is_dir() and not bump_dir.is_symlink():
        bump_crt, bump_key = bump_dir / "ca.crt", bump_dir / "ca.key"
        have_b_crt, have_b_key = nonempty(bump_crt), nonempty(bump_key)
        if have_b_crt != have_b_key:
            lone = bump_crt if have_b_crt else bump_key
            fail(
                f"only {lone.name} exists in certs/tls-bump/ — restore the matching "
                "interception CA file or rotate from Certificates"
            )
        if not have_b_crt and minted_appliance:
            country = (os.environ.get("SWG_CA_COUNTRY") or os.environ.get("SWG_COUNTRY") or "").strip() or None
            icert, ikey = crypto.generate_ca_pem(
                common_name="Amastan Interception CA",
                country=country,
            )
            write(bump_key, ikey, 0o600)
            write(bump_crt, icert, 0o644)
            print("created certs/tls-bump/ca.crt and certs/tls-bump/ca.key (Amastan Interception CA)")

    ip_sans = [ip for ip in dict.fromkeys([args.data_ip, args.mgmt_ip]) if ip]
    if not (nonempty(srv_crt) and nonempty(srv_key)):
        chain, key = crypto.issue_leaf_pem(
            args.primary, ca_crt, ca_key,
            dns_sans=[args.primary], ip_sans=ip_sans,
            validity_days=args.leaf_days, organization="AI-SWG", country="US",
        )
        # Envoy reads these as root; group-read matches bootstrap_appliance_tls.py.
        write(srv_key, key, 0o640)
        write(srv_crt, chain, 0o644)
        print("created certs/server.crt and certs/server.key")

    if args.reissue_8443 or not nonempty(pem_8443):
        chain, key = crypto.issue_leaf_pem(
            args.data_ip, ca_crt, ca_key,
            dns_sans=["swg-sidecar.local"], ip_sans=[args.data_ip],
            validity_days=args.sidecar_days, organization="AI-SWG",
        )
        # HAProxy's official image runs as uid 99 (haproxy), not root: the PEM must be
        # readable by it. Same 0644 as scripts/appliance/ensure-sidecar-8443-cert.sh.
        if nonempty(pem_8443) and not pem_8443.is_symlink():
            # W2-PF11: a re-issue keeps the file's inode. HAProxy mounts this one file, so a
            # renamed new file would stay invisible to it; the stack start then reloads HAProxy
            # (prep_ca_followers).
            fd = os.open(pem_8443, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(key + chain)
                fh.flush()
                os.fsync(fh.fileno())
        else:
            write(pem_8443, key + chain, 0o644)
        print("created certs/sidecar-8443.pem")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
