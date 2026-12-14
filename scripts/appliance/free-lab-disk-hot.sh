#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; cd "$ROOT"
echo "== df =="; df -h / /home 2>/dev/null | head -10 || df -h | head -10
echo "== docker system df =="; docker system df 2>/dev/null || true
echo "== top du home =="; du -sh /home/swg/* 2>/dev/null | sort -h | tail -15 || true
echo "== top du project =="; du -sh /home/swg/swg-project/* 2>/dev/null | sort -h | tail -20 || true
# reclaim: dangling images + build cache
docker image prune -af 2>/dev/null | tail -3 || true
docker builder prune -af 2>/dev/null | tail -3 || true
docker container prune -f 2>/dev/null | tail -3 || true
# truncate fat json logs
find /var/lib/docker/containers -name "*-json.log" -size +50M -printf "%p %s\n" 2>/dev/null | head -30 || true
find /var/lib/docker/containers -name "*-json.log" -size +50M -exec truncate -s 10M {} \; 2>/dev/null || true
# prune old audit artifacts (keep measurements md)
find /home/swg/swg-project/docs/audits -type d -name "ztna-app-proxy-*" -mtime +0 -prune -exec rm -rf {} + 2>/dev/null || true
find /tmp -maxdepth 1 -type f -size +5M -mtime +0 -delete 2>/dev/null || true
find /home/swg/swg-project -path "*/node_modules/*" -prune -o -name "*.qcow2" -print 2>/dev/null | head -5 || true
# journal vacuum if permitted
journalctl --vacuum-size=50M 2>/dev/null | tail -3 || true
echo "== df after =="; df -h / /home 2>/dev/null | head -10 || df -h | head -10
echo OK

