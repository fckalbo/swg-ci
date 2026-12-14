#!/usr/bin/env python3
"""Bulk classify / proxy workers for probe-benign-bed.sh (appliance-local)."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

ABORT_UNHEALTHY = 2


def tsv_cell(v: object) -> str:
    return str(v if v is not None else "").replace("\t", " ").replace("\n", " ").replace("\r", " ")


def load_hosts(urls_file: Path) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()
    for line in urls_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        raw = line if "://" in line else f"http://{line}"
        host = (urlparse(raw).hostname or "").lower().rstrip(".")
        if not host or host in seen:
            continue
        seen.add(host)
        hosts.append(host)
    return hosts


def docker_health_ok(containers: list[str]) -> tuple[bool, str]:
    if not containers:
        return True, "no-containers"
    try:
        out = subprocess.check_output(
            [
                "docker",
                "inspect",
                "--format",
                "{{.Name}} {{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
                *containers,
            ],
            text=True,
            stderr=subprocess.STDOUT,
            timeout=15,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return False, f"docker_inspect_error {exc}"
    bad: list[str] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        name = parts[0].lstrip("/") if parts else "?"
        status = parts[1] if len(parts) > 1 else "?"
        if status not in {"healthy", "running"}:
            bad.append(f"{name}={status}")
    return (not bad), out.replace("\n", " | ") + ((" BAD:" + ",".join(bad)) if bad else "")


def sidecar_health_ok(sidecar: str, timeout: float = 5.0) -> tuple[bool, str]:
    url = sidecar.rstrip("/") + "/health"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = resp.getcode()
            body = resp.read(256).decode("utf-8", errors="replace")
        ok = code == 200
        return ok, f"http={code} {body[:120]}"
    except Exception as exc:  # noqa: BLE001 — health probe must not crash the bed
        return False, f"health_error {type(exc).__name__}:{exc}"


class HealthGate:
    def __init__(self, sidecar: str, containers: list[str], every: int) -> None:
        self.sidecar = sidecar
        self.containers = containers
        self.every = max(1, every)
        self.abort = False
        self.reason = ""
        self._n = 0

    def check(self, force: bool = False) -> bool:
        if self.abort:
            return False
        self._n += 1
        if not force and (self._n % self.every) != 0 and self._n != 1:
            return True
        dok, dnote = docker_health_ok(self.containers)
        sok, snote = sidecar_health_ok(self.sidecar)
        if not dok or not sok:
            self.abort = True
            self.reason = f"docker={dnote} sidecar={snote}"
            return False
        return True


def classify_one(
    host: str,
    sidecar: str,
    jwt: str,
    timeout: float,
) -> tuple[str, str, str, str, str, int]:
    url = f"http://{host}/"
    payload = json.dumps(
        {"url": url, "method": "GET", "jwt_token": jwt, "channel": "web"}
    ).encode("utf-8")
    req = urllib.request.Request(
        sidecar.rstrip("/") + "/classify",
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {jwt}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    t0 = time.perf_counter()
    http_code = "000"
    verdict = "error"
    score = ""
    reason = ""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            http_code = str(resp.getcode())
            raw = resp.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
            verdict = str(data.get("verdict") or "error")
            score = "" if data.get("score") is None else str(data.get("score"))
            reason = str(data.get("reason") or "")
        except json.JSONDecodeError:
            verdict = "error"
            reason = raw[:200]
    except urllib.error.HTTPError as exc:
        http_code = str(exc.code)
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        try:
            data = json.loads(body)
            verdict = str(data.get("verdict") or "error")
            score = "" if data.get("score") is None else str(data.get("score"))
            reason = str(data.get("reason") or data.get("detail") or body[:200])
        except json.JSONDecodeError:
            verdict = "error"
            reason = body[:200] or str(exc)
    except Exception as exc:  # noqa: BLE001
        verdict = "error"
        reason = f"{type(exc).__name__}:{exc}"
    ms = int(round((time.perf_counter() - t0) * 1000))
    return host, verdict, score, reason, http_code, ms


def is_swg_block_page(http_code: str, headers: str, body: str) -> bool:
    """SWG Wasm/sidecar block page: HTTP 403 plus Access-blocked title/copy.

    Origin 403 (Cloudflare challenge, Akamai Access Denied, CAPTCHA, etc.) is
    not a SWG fail — those must stay origin-other.
    """
    if http_code != "403":
        return False
    blob = f"{headers}\n{body}".lower()
    if "access block" in blob:
        return True
    if "<title>access blocked" in blob:
        return True
    return False


def proxy_one(host: str, proxy: str, timeout: int) -> tuple[str, str, str, int, str]:
    url = f"http://{host}/"
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="swg-bed-") as td:
        body_path = os.path.join(td, "body")
        hdr_path = os.path.join(td, "hdr")
        proc = subprocess.run(
            [
                "curl",
                "-sS",
                "--max-time",
                str(timeout),
                "--connect-timeout",
                "5",
                "--max-redirs",
                "0",
                "-x",
                proxy,
                "-o",
                body_path,
                "-D",
                hdr_path,
                "-w",
                "%{http_code}",
                url,
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 5,
        )
        http_code = (proc.stdout or "").strip() or "000"
        err = (proc.stderr or "").strip()
        try:
            with open(body_path, "rb") as fh:
                body = fh.read(4096).decode("utf-8", errors="replace")
        except OSError:
            body = ""
        try:
            with open(hdr_path, "r", encoding="utf-8", errors="replace") as fh:
                headers = fh.read(4096)
        except OSError:
            headers = ""
    ms = int(round((time.perf_counter() - t0) * 1000))
    err_l = err.lower()
    timed_out = (
        http_code in {"000", ""}
        or proc.returncode in {28, 7, 52, 56}
        or "timed out" in err_l
        or "timeout" in err_l
        or "connection reset" in err_l
        or "empty reply" in err_l
        or "could not resolve" in err_l
        or "couldn't resolve" in err_l
        or "failed to connect" in err_l
    )
    if is_swg_block_page(http_code, headers, body):
        kind = "swg-403"
        note = (body[:160] or headers[:120]).replace("\n", " ")
    elif timed_out:
        kind = "skip"
        note = err[:200] or f"http={http_code} curl_rc={proc.returncode}"
        http_code = http_code if http_code and http_code != "000" else "000"
    elif http_code in {"200", "301", "302"}:
        kind = "origin-ok"
        loc = ""
        for line in headers.splitlines():
            if line.lower().startswith("location:"):
                loc = line.split(":", 1)[1].strip()
                break
        note = loc or body[:80].replace("\n", " ")
    else:
        kind = "origin-other"
        note = (err or body[:120] or headers.splitlines()[0] if headers else "").replace("\n", " ")
    return host, http_code, kind, ms, note


def run_pool(
    hosts: list[str],
    workers: int,
    gate: HealthGate,
    fn: Callable,
    writer,
    progress_every: int = 50,
) -> tuple[int, int]:
    done = 0
    aborted_at = 0
    if not gate.check(force=True):
        print(f"ABORT before start: {gate.reason}", file=sys.stderr)
        return 0, 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fn, h): h for h in hosts}
        for fut in as_completed(futs):
            if gate.abort:
                fut.cancel()
                continue
            host = futs[fut]
            try:
                row = fut.result()
            except Exception as exc:  # noqa: BLE001
                row = None
                writer(host, exc)
            else:
                writer(*row if isinstance(row, tuple) else (row,))
            done += 1
            if done % progress_every == 0:
                print(f"PROGRESS {done}/{len(hosts)}", flush=True)
            if not gate.check():
                aborted_at = done
                print(f"ABORT unhealthy after {done}: {gate.reason}", file=sys.stderr, flush=True)
                for pending in futs:
                    pending.cancel()
                break
    return done, aborted_at


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("classify", "proxy"), required=True)
    ap.add_argument("--urls", required=True)
    ap.add_argument("--out", required=True, help="TSV output path")
    ap.add_argument("--sidecar", default="http://127.0.0.1:8010")
    ap.add_argument("--proxy", default="http://192.168.122.79:80")
    ap.add_argument("--jwt", default="")
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--timeout", type=float, default=0.0)
    ap.add_argument("--health-every", type=int, default=50)
    ap.add_argument(
        "--containers",
        default="swg-project-haproxy-1,swg-project-envoy-a-1,swg-project-envoy-b-1,swg-project-sidecar-a-1,swg-project-triton-1",
    )
    args = ap.parse_args()

    hosts = load_hosts(Path(args.urls))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    containers = [c.strip() for c in args.containers.split(",") if c.strip()]
    gate = HealthGate(args.sidecar, containers, args.health_every)
    conc = max(1, args.concurrency)

    aborted = {"n": 0}

    if args.mode == "classify":
        if not args.jwt:
            print("ERROR: --jwt required for classify", file=sys.stderr)
            return 1
        timeout = args.timeout or 20.0
        with out.open("w", encoding="utf-8") as fh:
            fh.write("host\tverdict\tscore\treason\thttp\tms\n")
            fh.flush()

            def write_cls(host, verdict="error", score="", reason="", http="000", ms=0):
                if isinstance(verdict, Exception):
                    reason = f"{type(verdict).__name__}:{verdict}"
                    verdict = "error"
                    score, http, ms = "", "000", 0
                fh.write(
                    "\t".join(
                        tsv_cell(x) for x in (host, verdict, score, reason, http, ms)
                    )
                    + "\n"
                )
                fh.flush()

            done, aborted_at = run_pool(
                hosts,
                min(conc, 10),
                gate,
                lambda h: classify_one(h, args.sidecar, args.jwt, timeout),
                write_cls,
            )
    else:
        timeout = int(args.timeout or 8)
        with out.open("w", encoding="utf-8") as fh:
            fh.write("host\thttp\tkind\tms\tnote\n")
            fh.flush()

            def write_px(host, http="000", kind="skip", ms=0, note=""):
                if isinstance(http, Exception):
                    note = f"{type(http).__name__}:{http}"
                    http, kind, ms = "000", "skip", 0
                fh.write("\t".join(tsv_cell(x) for x in (host, http, kind, ms, note)) + "\n")
                fh.flush()

            done, aborted_at = run_pool(
                hosts,
                min(conc, 8),
                gate,
                lambda h: proxy_one(h, args.proxy, timeout),
                write_px,
            )

    aborted["n"] = aborted_at
    print(f"DONE mode={args.mode} attempted={done} total={len(hosts)} aborted_at={aborted_at}")
    if gate.abort:
        Path(str(out) + ".abort").write_text(gate.reason + "\n", encoding="utf-8")
        return ABORT_UNHEALTHY
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
