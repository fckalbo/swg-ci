#!/usr/bin/env python3
"""Debug probe for intermittent proxy empty-reply failures (session cd4120).

Writes NDJSON to .cursor/debug-cd4120.log on the repo host.
Run from hypervisor: python3 scripts/appliance/debug_proxy_flap.py [--watch SECONDS] [--once]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEBUG_LOG = ROOT / ".cursor" / "debug-cd4120.log"
SESSION_ID = "cd4120"
APPLIANCE = "swg@192.168.122.78"
PROXY = "http://192.168.122.79:80"
RUN_ID = "baseline"


def _log(hypothesis_id: str, location: str, message: str, data: dict) -> None:
    # #region agent log
    payload = {
        "sessionId": SESSION_ID,
        "hypothesisId": hypothesis_id,
        "location": location,
        "message": message,
        "data": data,
        "timestamp": int(time.time() * 1000),
        "runId": RUN_ID,
    }
    DEBUG_LOG.parent.mkdir(parents=True, exist_ok=True)
    with DEBUG_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(payload, default=str) + "\n")
    # #endregion


def _curl_proxy(url: str, timeout: int = 8) -> dict:
    cmd = [
        "curl", "-sS", "-m", str(timeout), "-o", "/dev/null",
        "-w", "%{http_code}|%{size_download}|%{time_total}|%{errormsg}",
        "-x", PROXY, url,
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
        parts = (r.stdout.strip() or "000|0|0|").split("|")
        return {
            "ok": r.returncode == 0 and parts[0].startswith(("2", "3")),
            "http_code": parts[0] if parts else "000",
            "bytes": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0,
            "time_s": float(parts[2]) if len(parts) > 2 else 0,
            "curl_rc": r.returncode,
            "err": (parts[3] if len(parts) > 3 else "") or r.stderr.strip()[:200],
        }
    except Exception as exc:
        return {"ok": False, "http_code": "000", "curl_rc": -1, "err": str(exc)[:200]}


def _ssh(cmd: str, timeout: int = 25) -> tuple[int, str, str]:
    try:
        r = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", APPLIANCE, cmd],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return r.returncode, r.stdout.strip(), r.stderr.strip()[:400]
    except Exception as exc:
        return -1, "", str(exc)[:400]


def _probe_once() -> bool:
    """Return True if proxy path healthy."""
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    ex = _curl_proxy("http://example.com/")
    bing = _curl_proxy("https://www.bing.com/")
    _log("H1", "debug_proxy_flap.py:proxy_curl", "explicit proxy smoke", {
        "ts": ts, "example": ex, "bing": bing,
    })

    rc, sidecar, _ = _ssh("curl -sS -m 5 http://127.0.0.1:8010/health")
    sidecar_ok = rc == 0 and "ok" in sidecar
    _log("H3", "debug_proxy_flap.py:sidecar_health", "sidecar /health", {
        "ts": ts, "rc": rc, "body": sidecar[:200], "ok": sidecar_ok,
    })

    # H2: envoy :80 listener bind inside containers
    rc_a, tcp_a, _ = _ssh(
        "docker exec swg-project-envoy-a-1 awk '$2 ~ /:0050$/ && $4==\"0A\" {c++} END{print c+0}' /proc/net/tcp 2>/dev/null"
    )
    rc_b, tcp_b, _ = _ssh(
        "docker exec swg-project-envoy-b-1 awk '$2 ~ /:0050$/ && $4==\"0A\" {c++} END{print c+0}' /proc/net/tcp 2>/dev/null"
    )
    _log("H2", "debug_proxy_flap.py:envoy_listen", "envoy port 80 LISTEN count", {
        "ts": ts,
        "envoy_a_listen": int(tcp_a or "0"),
        "envoy_b_listen": int(tcp_b or "0"),
    })

    # H1/H4: HAProxy recent backend lines — queue depth and termination flags
    rc, haproxy_logs, _ = _ssh(
        "docker logs --since 2m swg-project-haproxy-1 2>&1 | grep fe_http | tail -8"
    )
    queue_depths = []
    for line in haproxy_logs.splitlines():
        m = re.search(r"(\d+/\d+/\d+/\d+/\d+)\s+\d+/\d+$", line)
        if m:
            queue_depths.append(m.group(1))
    _log("H1", "debug_proxy_flap.py:haproxy_tcplog", "HAProxy TCP backend queue stats", {
        "ts": ts, "recent_queues": queue_depths, "sample_lines": haproxy_logs.splitlines()[-3:],
    })

    # H3: classify canary via sidecar (Wasm path dependency)
    rc, classify_out, classify_err = _ssh(
        # F-133: bearer via remote header file (never on curl argv).
        "cd ~/swg-project && tok=$(python3 scripts/identity/generate_jwt.py --sub debug-probe --tenant_id global --roles superadmin --audience swg-classify 2>/dev/null | tail -1) && "
        "hdr=$(mktemp) && chmod 600 \"$hdr\" && printf 'Authorization: Bearer %s\\n' \"$tok\" >\"$hdr\" && "
        "curl -sS -m 8 -H @\"$hdr\" http://127.0.0.1:8010/classify/test-canary; rm -f \"$hdr\""
    )
    _log("H3", "debug_proxy_flap.py:classify_canary", "sidecar classify canary", {
        "ts": ts, "rc": rc, "body": classify_out[:200], "err": classify_err[:200],
    })

    # H4: HAProxy worker PIDs (master/worker stability)
    rc, haproxy_top, _ = _ssh("docker top swg-project-haproxy-1 2>/dev/null | tail -n +2")
    _log("H4", "debug_proxy_flap.py:haproxy_procs", "HAProxy process tree", {
        "ts": ts, "lines": haproxy_top.splitlines()[:5],
    })

    # H5: compose profile label on running sidecar
    rc, compose_files, _ = _ssh(
        "docker inspect swg-project-sidecar-a-1 --format '{{index .Config.Labels \"com.docker.compose.project.config_files\"}}' 2>/dev/null"
    )
    _log("H5", "debug_proxy_flap.py:compose_profile", "sidecar compose config files", {
        "ts": ts, "config_files": compose_files[:500],
    })

    # Envoy wasm/sidecar errors when proxy down
    if not ex.get("ok"):
        rc, envoy_err, _ = _ssh(
            "docker logs --since 3m swg-project-envoy-a-1 2>&1 | "
            "grep -iE 'fail_open|503|504|sidecar|degraded|reset|empty' | tail -12"
        )
        _log("H3", "debug_proxy_flap.py:envoy_errors_on_fail", "envoy errors during proxy fail", {
            "ts": ts, "lines": envoy_err.splitlines(),
        })

    healthy = ex.get("ok") and sidecar_ok
    _log("ALL", "debug_proxy_flap.py:summary", "probe cycle complete", {
        "ts": ts, "proxy_healthy": healthy, "example_http": ex.get("http_code"),
    })
    return healthy


def main() -> int:
    global RUN_ID
    p = argparse.ArgumentParser(description="Debug proxy flap probe (session cd4120)")
    p.add_argument("--watch", type=int, default=0, help="Poll every N seconds (0=once)")
    p.add_argument("--once", action="store_true", help="Single probe (default)")
    p.add_argument("--run-id", default="baseline", help="runId tag for NDJSON")
    args = p.parse_args()
    RUN_ID = args.run_id

    if args.watch > 0:
        print(f"Watching proxy every {args.watch}s — logs -> {DEBUG_LOG}", file=sys.stderr)
        fail_streak = 0
        while True:
            ok = _probe_once()
            if ok:
                fail_streak = 0
                print(".", end="", flush=True, file=sys.stderr)
            else:
                fail_streak += 1
                print(f"\nFAIL #{fail_streak}", file=sys.stderr)
                if fail_streak >= 2:
                    _log("ALL", "debug_proxy_flap.py:flap_detected", "consecutive proxy failures", {
                        "fail_streak": fail_streak,
                    })
            time.sleep(args.watch)
    else:
        ok = _probe_once()
        print("OK" if ok else "FAIL", file=sys.stderr)
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
