#!/usr/bin/env python3
"""Bootstrap pilot CA + Envoy server leaf certificates for lab appliance."""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path

try:
    from scripts.runtime import cert_rotation_lib as crl
    from scripts.runtime.certmgmt import crypto as cert_crypto
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from scripts.runtime import cert_rotation_lib as crl  # type: ignore
    from certmgmt import crypto as cert_crypto  # type: ignore


def generate_ca_pem(
    common_name: str = cert_crypto.APPLIANCE_CA_CN,
    valid_days: int = 3650,
    *,
    organization: str | None = "Amastan",
    organizational_unit: str | None = None,
    country: str | None = "US",
    key_size: int = 4096,
) -> tuple[str, str]:
    """Thin wrapper — issuance lives in certmgmt.crypto (Amastan Appliance CA)."""
    return cert_crypto.generate_ca_pem(
        common_name,
        valid_days,
        organization=organization,
        organizational_unit=organizational_unit,
        country=country,
        key_size=key_size,
    )


def issue_server_pem(
    primary_dns: str,
    sans: list[str],
    ca_cert_path: Path,
    ca_key_path: Path,
    valid_days: int = 90,
) -> tuple[str, str]:
    """Bootstrap leaf with US/AI-SWG subject defaults via certmgmt.crypto."""
    dns_sans: list[str] = []
    ip_sans: list[str] = []
    for raw in sans:
        name = raw.strip()
        if not name:
            continue
        try:
            ipaddress.ip_address(name)
            ip_sans.append(name)
        except ValueError:
            dns_sans.append(name)
    return cert_crypto.issue_leaf_pem(
        primary_dns,
        ca_cert_path,
        ca_key_path,
        dns_sans=dns_sans,
        ip_sans=ip_sans,
        validity_days=valid_days,
        organization="AI-SWG",
        country="US",
    )


def _backup(path: Path) -> None:
    if path.exists():
        backup = path.with_suffix(path.suffix + ".bak")
        backup.write_bytes(path.read_bytes())


def _cert_key_mismatch(server_crt: Path, server_key: Path) -> bool:
    if not server_crt.exists() or not server_key.exists():
        return False
    try:
        import subprocess

        crt_md5 = subprocess.check_output(
            ["openssl", "x509", "-noout", "-modulus", "-in", str(server_crt)],
            text=True,
        )
        key_md5 = subprocess.check_output(
            ["openssl", "rsa", "-noout", "-modulus", "-in", str(server_key)],
            text=True,
        )
        return crt_md5 != key_md5
    except Exception:
        return True


def _needs_server_reissue(server_crt: Path, min_days: float, server_key: Path | None = None) -> bool:
    if server_key and _cert_key_mismatch(server_crt, server_key):
        return True
    if not server_crt.exists():
        return True
    try:
        leaf = crl.load_first_leaf_cert(server_crt)
        days = crl.days_to_expiry(crl.certificate_not_after_utc(leaf))
        return days < min_days
    except Exception:
        return True


def _path_readable(path: Path) -> bool:
    """True when the file exists and this process can open it for read."""
    if not path.exists():
        return False
    try:
        with path.open("rb") as fh:
            fh.read(1)
        return True
    except OSError:
        return False


def bootstrap(
    certs_dir: Path,
    primary_dns: str,
    extra_sans: list[str],
    force_ca: bool = False,
    force_server: bool = False,
    min_days: float = 7.0,
    valid_days: int = 90,
) -> bool:
    certs_dir.mkdir(parents=True, exist_ok=True)
    ca_crt = certs_dir / "ca.crt"
    ca_key = certs_dir / "ca.key"
    srv_crt = certs_dir / "server.crt"
    srv_key = certs_dir / "server.key"

    changed = False

    # Root-only ca.key (cert-rotator) must not traceback on every deploy (doc 24 §A3).
    if ca_crt.exists() and ca_key.exists() and not _path_readable(ca_key) and not force_ca:
        print(
            "OK: CA present (managed by cert-rotator) — skip bootstrap (ca.key not readable)",
            file=sys.stderr,
        )
        if srv_crt.exists() and srv_key.exists() and not force_server:
            print(f"OK: leaving existing server leaf in place — {srv_crt}")
            return False
        print(
            "WARN: server leaf needs reissue but ca.key is unreadable — run as root/cert-rotator",
            file=sys.stderr,
        )
        return False

    ca_regenerated = False
    if force_ca or not ca_key.exists() or not ca_crt.exists() or _cert_key_mismatch(ca_crt, ca_key):
        if ca_crt.exists() and not ca_key.exists():
            print("WARN: ca.crt exists without ca.key — regenerating pilot CA (re-import ca.crt on clients)", file=sys.stderr)
        if ca_crt.exists():
            _backup(ca_crt)
        if ca_key.exists():
            _backup(ca_key)
        cert_pem, key_pem = generate_ca_pem()
        ca_crt.write_text(cert_pem, encoding="utf-8")
        ca_key.write_text(key_pem, encoding="utf-8")
        os.chmod(ca_key, 0o600)
        changed = True
        ca_regenerated = True
        print(f"OK: wrote {ca_crt} and {ca_key}")

    # Wave 2 Q9 / W4-CA round 7: same contract as tls-bootstrap.py — mint
    # Amastan Interception CA ONLY in the same boot that mints/regenerates the appliance
    # CA. Existing appliance CA + empty tls-bump/: restore the shared appliance CA copy
    # (legacy). Lone files: warn.
    bump_dir = certs_dir / "tls-bump"
    if bump_dir.is_dir() and not bump_dir.is_symlink():
        bump_crt, bump_key = bump_dir / "ca.crt", bump_dir / "ca.key"
        have_b_crt, have_b_key = bump_crt.exists() and bump_crt.stat().st_size > 0, bump_key.exists() and bump_key.stat().st_size > 0
        if have_b_crt != have_b_key:
            lone = bump_crt if have_b_crt else bump_key
            print(
                f"WARN: only {lone.name} exists in certs/tls-bump/ — restore the matching "
                "interception CA file or rotate from Certificates",
                file=sys.stderr,
            )
        elif not have_b_crt and ca_regenerated:
            icert, ikey = generate_ca_pem(common_name=cert_crypto.INTERCEPTION_CA_CN)
            bump_crt.write_text(icert, encoding="utf-8")
            bump_key.write_text(ikey, encoding="utf-8")
            os.chmod(bump_key, 0o600)
            changed = True
            print(f"OK: wrote {bump_crt} and {bump_key} ({cert_crypto.INTERCEPTION_CA_CN})")
        elif not have_b_crt and ca_crt.exists() and ca_key.exists():
            bump_crt.write_text(ca_crt.read_text(encoding="utf-8"), encoding="utf-8")
            bump_key.write_text(ca_key.read_text(encoding="utf-8"), encoding="utf-8")
            os.chmod(bump_key, 0o600)
            changed = True
            print(
                "Interception CA missing — restored the shared appliance CA (legacy); "
                "split through the CA transition"
            )

    if force_server or ca_regenerated or _needs_server_reissue(srv_crt, min_days, srv_key) or not srv_key.exists():
        if srv_crt.exists():
            _backup(srv_crt)
        if srv_key.exists():
            _backup(srv_key)
        chain, key = issue_server_pem(primary_dns, extra_sans, ca_crt, ca_key, valid_days=valid_days)
        srv_crt.write_text(chain, encoding="utf-8")
        srv_key.write_text(key, encoding="utf-8")
        # CA private key: owner-only. Server key: group-readable for Envoy non-root workers.
        os.chmod(ca_key, 0o600)
        os.chmod(srv_key, 0o640)
        changed = True
        print(f"OK: wrote {srv_crt} and {srv_key} (primary={primary_dns}, sans={len(extra_sans) + 1})")
    else:
        print(f"OK: server cert valid (>={min_days:.0f} days) — {srv_crt}")

    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap lab appliance TLS material")
    parser.add_argument("--certs-dir", type=Path, default=Path("certs"))
    parser.add_argument("--primary", default="swg.local", help="Primary DNS CN / first SAN")
    parser.add_argument("--san", action="append", default=[], dest="sans", help="Extra SAN (DNS or IP)")
    parser.add_argument("--force-ca", action="store_true")
    parser.add_argument("--force-server", action="store_true")
    parser.add_argument("--min-days", type=float, default=7.0, help="Reissue server cert if fewer days remain")
    parser.add_argument("--valid-days", type=int, default=90, help="Server cert validity period")
    args = parser.parse_args()

    default_sans = ["localhost", "127.0.0.1"]
    data_ip = (os.environ.get("SWG_DATA_IP") or "").strip()
    if data_ip:
        default_sans.append(data_ip)
    sans = default_sans + [s for s in args.sans if s not in default_sans]

    changed = bootstrap(
        args.certs_dir.resolve(),
        args.primary.strip().lower(),
        sans,
        force_ca=args.force_ca,
        force_server=args.force_server,
        min_days=args.min_days,
        valid_days=args.valid_days,
    )
    print(f"CHANGED={'1' if changed else '0'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
