#!/usr/bin/env bash
# SWG-OBS-07: a System notification reaches a mailbox end to end
#   inbox event → dispatcher (preferences, idempotency) → mail-engine → SMTP → Mailpit (lab).
# Runs inside sidecar-a with the app's own modules; uses a temporary team mailbox and cleans up.
# Needs FF_MAIL_ENGINE_ENABLED and SWG_LAB_MAIL (Mailpit). Exit 0 = mail found, 1 = not found, 2 = not applicable.
set -euo pipefail
SA="$(docker ps --format '{{.Names}}' | grep -m1 'sidecar-a' || true)"
MP="$(docker ps --format '{{.Names}}' | grep -m1 'mailpit' || true)"
ME="$(docker ps --format '{{.Names}}' | grep -m1 'mail-engine' || true)"
if [[ -z "${SA}" || -z "${MP}" || -z "${ME}" ]]; then
  echo "SKIP: needs sidecar-a, mail-engine and mailpit (FF_MAIL_ENGINE_ENABLED=true, SWG_LAB_MAIL=1)"
  exit 2
fi
docker exec -i -e PYTHONPATH=/app "${SA}" python3 - <<'PY'
import asyncio, json, sys, time, urllib.request
from datetime import UTC, datetime

from app import database
from app.notifications import dispatch, inbox, preferences

RCPT = "qa-obs07@amastan.test"
KEY = f"qa:obs07:{int(time.time())}"


def mailpit_subjects():
    with urllib.request.urlopen("http://mailpit:8025/api/v1/search?query=" + RCPT, timeout=5) as r:
        return [m.get("Subject", "") for m in json.load(r).get("messages", [])]


async def main() -> int:
    await database.init_mongo()
    shared_id = f"{preferences.SHARED_PREFIX}{RCPT}"
    try:
        await preferences.save_shared({"email": RCPT}, actor="qa-obs07")
        await dispatch.run_once()  # baseline for the new recipient (no old problems mailed)
        await inbox.upsert_firing(KEY, source="qa", name="SwgNotifyEmailDrill", severity="critical",
                                  summary="QA SWG-OBS-07 drill")
        res = await dispatch.run_once()
        print(f"dispatch: {res}")
        for _ in range(10):
            if any("Notification email drill" in s for s in mailpit_subjects()):
                print("PASS: drill mail delivered to Mailpit")
                return 0
            await asyncio.sleep(2)
        print("FAIL: drill mail not found in Mailpit")
        return 1
    finally:
        await inbox.resolve(KEY)
        await preferences.delete_shared(shared_id)
        await database.mongo_collection.database[dispatch._STATE].delete_one({"_id": shared_id})


sys.exit(asyncio.run(main()))
PY
