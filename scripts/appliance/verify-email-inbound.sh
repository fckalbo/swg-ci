#!/usr/bin/env bash
# SWG-EM-01: inbound mail is processed (link-check pipeline), whichever container runs it:
# mail-engine with FF_MAIL_ENGINE_INBOUND, else email-ingester. Drops one .eml with a benign link
# into the inbox volume and waits until it leaves the inbox for outbox / quarantine / archive.
# Exit 0 = processed, 1 = stuck, 2 = no inbound pipeline running.
set -euo pipefail
C=""
ME="$(docker ps --format '{{.Names}}' | grep -m1 'mail-engine' || true)"
if [[ -n "${ME}" ]] && docker exec "${ME}" printenv FF_MAIL_ENGINE_INBOUND 2>/dev/null | grep -qiE '^(1|true|yes)$'; then
  C="${ME}"
else
  C="$(docker ps --format '{{.Names}}' | grep -m1 'email-ingester' || true)"
fi
[[ -z "${C}" ]] && { echo "SKIP: no inbound mail pipeline running"; exit 2; }
NAME="qa-em01-$(date +%s).eml"
TMP="$(mktemp)"; trap 'rm -f "${TMP}"' EXIT
printf 'From: qa@amastan.test\r\nTo: user@customer.test\r\nSubject: QA SWG-EM-01\r\nMessage-ID: <%s@amastan.test>\r\n\r\nPlease see https://example.com/qa-em01\r\n' "${NAME}" > "${TMP}"
# Copy under a non-.eml name, then rename inside: the watcher never sees a partial file.
docker cp "${TMP}" "${C}:/data/eml-inbox/.${NAME}.part"
docker exec "${C}" mv "/data/eml-inbox/.${NAME}.part" "/data/eml-inbox/${NAME}"
for _ in $(seq 1 30); do
  sleep 2
  if ! docker exec "${C}" test -e "/data/eml-inbox/${NAME}"; then
    where="$(docker exec "${C}" sh -c "ls /data/eml-outbox /var/lib/ai-swg/quarantine /var/lib/ai-swg/email-archive /var/lib/ai-swg/email-dead-letter 2>/dev/null | grep -c '${NAME%.eml}' || true")"
    echo "PASS: ${NAME} processed by ${C} (found in ${where} output folder(s))"
    exit 0
  fi
done
echo "FAIL: ${NAME} still in the inbox of ${C} after 60 s"
exit 1
