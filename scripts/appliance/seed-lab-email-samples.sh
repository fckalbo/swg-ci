#!/usr/bin/env bash
# Drop sample .eml files into the email ingester inbox (lab smoke).
set -euo pipefail

# ME-4: inbound runs in mail-engine when FF_MAIL_ENGINE_INBOUND is on, else in email-ingester.
_me="$(docker ps --filter 'name=mail-engine' --format '{{.Names}}' | head -n1)"
if [[ -n "${_me}" ]] && docker exec "${_me}" printenv FF_MAIL_ENGINE_INBOUND 2>/dev/null | grep -qiE '^(1|true|yes)$'; then
  _default_ing="${_me}"
else
  _default_ing="$(docker ps --filter 'name=email-ingester' --format '{{.Names}}' | head -n1)"
fi
ING="${EMAIL_INGESTER_CONTAINER:-${_default_ing}}"
if [[ -z "${ING}" ]]; then
  echo "seed-lab-email-samples: no inbound mail container (mail-engine inbound or email-ingester)" >&2
  exit 1
fi

COUNT="${EMAIL_SAMPLE_COUNT:-5}"
RUN_ID="${EMAIL_SAMPLE_RUN_ID:-$(date +%s)}"
echo "==> seeding ${COUNT} samples into ${ING} (run ${RUN_ID})"

for i in $(seq 1 "${COUNT}"); do
  docker exec "${ING}" python3 -c "
from pathlib import Path
i = ${i}
run_id = ${RUN_ID}
body = '''From: gate@example.com
To: user@example.com
Subject: Lab email sample ''' + str(i) + ''' run ''' + str(run_id) + '''
Message-ID: <lab-email-''' + str(run_id) + '''-''' + str(i) + '''@example.com>
Date: Mon, 01 Jan 2024 12:00:00 +0000
Content-Type: text/plain; charset=utf-8

Please review https://example.com/lab/''' + str(run_id) + '''/''' + str(i) + ''' today.
'''
Path(f'/data/eml-inbox/lab-{run_id}-{i}.eml').write_text(body, encoding='utf-8')
print(f'wrote lab-{run_id}-{i}.eml')
"
done

echo "==> waiting for processing..."
for _ in $(seq 1 30); do
  out="$(docker exec "${ING}" ls /data/eml-outbox 2>/dev/null | wc -l || echo 0)"
  if [[ "${out}" -ge "${COUNT}" ]]; then
    echo "seed-lab-email-samples: PASSED (${out} delivered)"
    exit 0
  fi
  sleep 2
done

echo "seed-lab-email-samples: WARN — only $(docker exec "${ING}" ls /data/eml-outbox 2>/dev/null | wc -l) delivered (check ingester logs)" >&2
exit 0
