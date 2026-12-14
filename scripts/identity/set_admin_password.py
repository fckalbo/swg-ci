#!/usr/bin/env python3
"""Set MongoDB ``swg.admin_users.password_hash`` for a username (bcrypt).

Local console recovery only (run on the appliance, not over the network admin API).
Use when you cannot sign in: e.g. bootstrap seeded ``admin`` with a random password
(``ADMIN_PASSWORD_HASH`` unset), JWT signing-key rotation that orphans encrypted TOTP
secrets, or you need to recover without calling the admin API.

Applies the same console password policy as the sidecar (length, common list, username,
72-byte bcrypt cap, NFKC).

``--clear-totp`` also clears the second step (secret + recovery hashes), bumps
``auth_epoch`` / ``auth_changed_at``, and writes an ``admin_audit`` trail entry so the
operator can re-enrol after a password reset.

Examples::

    export MONGODB_URI=mongodb://127.0.0.1:27017
    python scripts/identity/set_admin_password.py --username admin --password 'your-strong-password'
    python scripts/identity/set_admin_password.py --username admin --password 'your-strong-password' --clear-totp

Host deps: ``pip install pymongo bcrypt`` (use a venv if PEP 668 blocks system pip).
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import bcrypt
from pymongo import MongoClient

# Repo root on sys.path so the shared policy module is importable when run from a checkout.
_REPO = Path(__file__).resolve().parents[2]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))


def _check_policy(password: str, username: str) -> str:
    try:
        from sidecar.app.password_policy import validate_password

        return validate_password(password, username)
    except ImportError:
        # Minimal fallback when the sidecar package is not importable on the host.
        import unicodedata

        pw = unicodedata.normalize("NFKC", password or "")
        if len(pw) < 12:
            raise SystemExit("error: password must be at least 12 characters") from None
        if len(pw.encode("utf-8")) > 72:
            raise SystemExit("error: password must be at most 72 bytes (bcrypt limit)") from None
        return pw
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


def main() -> int:
    p = argparse.ArgumentParser(
        description="Update admin_users.password_hash in MongoDB (swg DB); optional --clear-totp."
    )
    p.add_argument("--username", default="admin", help="admin_users.username (default: admin)")
    p.add_argument("--password", required=True, help="New plain password (console password policy)")
    p.add_argument(
        "--clear-totp",
        action="store_true",
        help="Clear TOTP secret and recovery codes (local recovery after JWT key rotation)",
    )
    p.add_argument(
        "--mongodb-uri",
        default=os.environ.get("MONGODB_URI", "mongodb://127.0.0.1:27017"),
        help="Mongo URI (default: $MONGODB_URI or mongodb://127.0.0.1:27017)",
    )
    p.add_argument("--database", default="swg", help="Database name (default: swg)")
    args = p.parse_args()

    uname = args.username.strip()
    pw = _check_policy(args.password, uname)

    ph = bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    client = MongoClient(args.mongodb_uri, serverSelectionTimeoutMS=5000)
    try:
        db = client[args.database]
        coll = db["admin_users"]
        now = time.time()
        update: dict = {
            "$set": {
                "password_hash": ph,
                "auth_changed_at": now,
                "must_change_password": False,
            },
            "$inc": {"auth_epoch": 1},
            "$unset": {"must_change_password_expires_at": ""},
        }
        if args.clear_totp:
            update["$unset"].update(
                {
                    "totp_secret": "",
                    "totp_recovery_hashes": "",
                    "totp_enrolled_at": "",
                }
            )
            # Fresh enrolment window after local recovery.
            try:
                from sidecar.app import config as cfg

                hours = int(getattr(cfg, "ADMIN_TOTP_ENROLL_DEADLINE_HOURS", 72) or 72)
            except Exception:
                hours = 72
            update["$set"]["totp_enroll_by"] = now + hours * 3600

        res = coll.update_one({"username": uname}, update)
        if res.matched_count == 0:
            print(f"error: no user with username={args.username!r} in {args.database}.admin_users", file=sys.stderr)
            return 2

        # Trail entry (best-effort): local console recovery is visible in admin_audit.
        try:
            db["admin_audit"].insert_one(
                {
                    "timestamp": datetime.now(timezone.utc),
                    "user_id": "local-console",
                    "tenant_id": "global",
                    "action": "admin_user_password_set_local"
                    if not args.clear_totp
                    else "admin_user_totp_cleared_local",
                    "details": {
                        "username": uname,
                        "clear_totp": bool(args.clear_totp),
                        "source": "set_admin_password.py",
                    },
                }
            )
        except Exception as exc:
            print(f"warning: audit trail write failed: {exc}", file=sys.stderr)

        msg = f"ok: updated password_hash for username={args.username!r} (modified={res.modified_count})"
        if args.clear_totp:
            msg += "; cleared totp_secret and recovery codes"
        print(msg)
    except Exception as exc:
        if "Connection refused" in str(exc) or "ServerSelectionTimeoutError" in type(exc).__name__:
            print(
                "error: cannot reach Mongo at this URI from the host.\n"
                "  HA stack does not publish :27017 on localhost.\n"
                "  Use: ./scripts/identity/set-admin-password-ha.sh 'YourPassword'\n"
                "  Or run this script from a container on swg-network with:\n"
                "  --mongodb-uri 'mongodb://mongo-rs-0:27017,mongo-rs-1:27017,mongo-rs-2:27017/?replicaSet=rs0'",
                file=sys.stderr,
            )
        raise
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
