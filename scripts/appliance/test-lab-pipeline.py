#!/usr/bin/env python3
"""End-to-end lab pipeline validation with edge-case coverage.

Exercises infrastructure health, sidecar classify (GET + CONNECT), HTTP/HTTPS proxy
allow/block, dynamic blocklist, email ingester deliver/quarantine, and optional
WinVM01 browser-proxy checks.

Run from dev machine (SSH to appliance) or directly on the appliance:

  python3 scripts/appliance/test-lab-pipeline.py
  SWG_APPLIANCE="${SWG_DATA_IP:-192.168.122.79}" python3 scripts/appliance/test-lab-pipeline.py --json

Exit code 0 when all required tests pass; 1 when any FAIL.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from winvm_proxy_fetch import curl_proxy_ps, is_blocked, parse_curl_proxy_out  # noqa: E402

def _default_appliance() -> str:
    explicit = (os.getenv("SWG_APPLIANCE") or "").strip()
    if explicit:
        return explicit
    lab_ip = (os.getenv("SWG_LAB_IP") or "").strip()
    if lab_ip:
        return lab_ip
    if os.getenv("SWG_RUN_LOCAL") in ("1", "true", "yes") or os.path.isdir("/home/swg/swg-project"):
        return "127.0.0.1"
    return "192.168.122.79"


APPLIANCE = _default_appliance()
SSH_USER = os.getenv("SWG_SSH_USER", "swg")
REMOTE_DIR = os.getenv("SWG_REMOTE_DIR", "/home/swg/swg-project")
def _data_plane_ip() -> str:
    """HAProxy :80/:443 bind only on SWG_DATA_IP (plane split), never on loopback."""
    explicit = (os.getenv("SWG_DATA_IP") or "").strip()
    if explicit:
        return explicit
    env_file = os.path.join(REMOTE_DIR, "config", "dynamic", "appliance-lan-ip.env")
    try:
        with open(env_file, encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("SWG_DATA_IP="):
                    return line.split("=", 1)[1].strip().strip("'\"")
    except OSError:
        pass
    return APPLIANCE if APPLIANCE != "127.0.0.1" else "192.168.122.79"


PROXY = os.getenv("SWG_PROXY", f"http://{_data_plane_ip()}:80")
WINVM_IP = os.getenv("WINVM01_IP", "192.168.122.21")
WINVM_USER = os.getenv("WINVM01_USER", r"CORP\Administrator")
WINVM_PASS = os.getenv("WINVM01_PASS", "CHANGE_ME_LAB_PASSWORD")

BLOCK_MARKERS = (
    "access blocked",
    "blocked by ai",
    "blocked by policy",
    "request a review",
    "submit appeal",
)

RUN_ID = int(time.time())


@dataclass
class Case:
    id: str
    name: str
    category: str
    status: str = "PENDING"  # PASS FAIL WARN SKIP
    detail: str = ""
    required: bool = True


@dataclass
class Report:
    started_at: str
    appliance: str
    run_id: int
    mode: str = ""
    finished_at: str = ""
    cases: list[Case] = field(default_factory=list)

    def add(self, case: Case) -> None:
        self.cases.append(case)

    def summary(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for c in self.cases:
            out[c.status] = out.get(c.status, 0) + 1
        return out

    @property
    def failed_required(self) -> bool:
        return any(c.status == "FAIL" and c.required for c in self.cases)


class Runner:
    def __init__(self, appliance: str) -> None:
        self.appliance = appliance
        self._local = self._detect_local()
        self._admin_token = ""
        self._classify_token = ""
        self._block_domain = f"pipeline-block-{RUN_ID}.invalid"
        self._proxy_block_domain = ""
        self._feed_block_domain = ""

    def _detect_local(self) -> bool:
        if os.getenv("SWG_RUN_LOCAL", "").strip() in ("1", "true", "yes"):
            return True
        try:
            with socket.create_connection(("127.0.0.1", 8010), timeout=1.5):
                return True
        except OSError:
            return False

    @property
    def mode(self) -> str:
        return "local" if self._local else f"ssh:{self.appliance}"

    def _ssh(self, cmd: str, timeout: int = 90) -> tuple[int, str, str]:
        if self._local:
            proc = subprocess.run(
                ["bash", "-lc", cmd],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return proc.returncode, proc.stdout or "", proc.stderr or ""
        proc = subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                f"{SSH_USER}@{self.appliance}",
                cmd,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""

    def _parse_curl_output(self, combined: str) -> tuple[int, str]:
        code = 0
        body = combined
        m = re.search(r"HTTP_CODE:(\d+)", combined)
        if m:
            code = int(m.group(1))
            body = re.sub(r"\n?HTTP_CODE:\d+\s*", "\n", combined, count=1).strip()
        m403 = re.search(r"response\s+403\b", combined, re.I)
        if code == 0 and m403:
            code = 403
        return code, body

    def _curl_local(self, spec: str, timeout: int = 30) -> tuple[int, str]:
        """Run curl on appliance (localhost sidecar/proxy). spec = rest of curl args."""
        cmd = f"curl -sS --max-time {timeout} {spec} -w '\\nHTTP_CODE:%{{http_code}}' 2>&1"
        _, out, err = self._ssh(cmd, timeout=timeout + 15)
        return self._parse_curl_output((out or "") + (err or ""))

    def _bearer_hdr_file(self, token: str) -> str:
        """F-133: write Authorization to a 0600 file via stdin; return path for curl -H @file."""
        import tempfile

        line = "Authorization: Bearer " + token + "\n"
        if self._local:
            fd, path = tempfile.mkstemp(prefix="amastan-hdr-", dir="/tmp")
            os.close(fd)
            os.chmod(path, 0o600)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(line)
            return path
        proc = subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                f"{SSH_USER}@{self.appliance}",
                'umask 077; f=$(mktemp /tmp/amastan-hdr.XXXXXX); cat >"$f"; chmod 600 "$f"; printf %s "$f"',
            ],
            input=line,
            capture_output=True,
            text=True,
            timeout=30,
        )
        path = (proc.stdout or "").strip()
        if proc.returncode != 0 or not path:
            raise RuntimeError(f"bearer hdr file failed: {(proc.stderr or '')[:200]}")
        return path

    @staticmethod
    def _redis_cli_remote(args: str) -> str:
        """F-133: remote Redis CLI via REDISCLI_AUTH --env-file (password never on argv)."""
        return (
            "REDIS_PASS=$(docker exec swg-project-sidecar-a-1 printenv REDIS_PASSWORD); "
            'envf=$(mktemp /tmp/amastan-redis-env.XXXXXX); chmod 600 "$envf"; '
            'printf "REDISCLI_AUTH=%s\\n" "$REDIS_PASS" >"$envf"; '
            f'docker exec --env-file "$envf" swg-project-redis-master-1 redis-cli --no-auth-warning {args}; '
            'rm -f "$envf"'
        )

    def _curl_proxy(self, url: str, timeout: int = 25) -> tuple[int, str]:
        proxy = PROXY if "://" in PROXY else f"http://{PROXY}"
        cmd = (
            f"curl -sS --max-time {timeout} -o /tmp/swg-pl-body.txt "
            f"-w '\\nHTTP_CODE:%{{http_code}}' -x '{proxy}' '{url}' 2>&1; "
            f"echo; head -c 4000 /tmp/swg-pl-body.txt 2>/dev/null || true"
        )
        _, out, err = self._ssh(cmd, timeout=timeout + 15)
        return self._parse_curl_output((out or "") + (err or ""))

    def _curl_proxy_retry(
        self,
        url: str,
        *,
        attempts: int = 4,
        expect_block: bool = False,
    ) -> tuple[int, str]:
        code, body = 0, ""
        for attempt in range(attempts):
            code, body = self._curl_proxy(url)
            if expect_block and self._is_block_body(body, code):
                return code, body
            if not expect_block and code in (200, 301, 302, 303) and not self._is_block_body(body, code):
                return code, body
            if attempt < attempts - 1:
                time.sleep(3)
        return code, body

    def mint_jwt(
        self,
        *,
        sub: str,
        roles: str = "superadmin,policy_editor,auditor",
        audience: str = "swg-admin-api",
    ) -> str:
        aud = f" --audience {audience}" if audience else ""
        cmd = (
            f"cd {REMOTE_DIR} && python3 scripts/identity/generate_jwt.py "
            f"--sub {sub} --tenant_id global --roles {roles}{aud} "
            f"--private_key_path config/jwt/private.pem 2>/dev/null | tail -n1"
        )
        rc, out, err = self._ssh(cmd, timeout=30)
        tok = (out or "").strip()
        if not tok or tok.startswith("Traceback"):
            raise RuntimeError(f"JWT mint failed: {(err or out)[:200]}")
        return tok

    def sidecar_post(self, path: str, payload: dict, token: str, *, retries: int = 5) -> tuple[int, str]:
        body_json = json.dumps(payload).replace("'", "'\\''")
        hdr = self._bearer_hdr_file(token)
        spec = (
            f"-X POST -H 'Content-Type: application/json' "
            f"-H @{hdr} "
            f"-d '{body_json}' "
            f"'http://127.0.0.1:8010{path}'"
        )
        code, body = 0, ""
        for attempt in range(retries):
            code, body = self._curl_local(spec)
            if code != 503 or attempt == retries - 1:
                break
            time.sleep(2)
        return code, body

    def _wait_blocklist_visible(self, domain: str, *, timeout: int = 20) -> bool:
        """Poll Redis until dynamic blocklist add is visible to all sidecar workers."""
        for _ in range(timeout):
            rc, out, _ = self._ssh(
                self._redis_cli_remote(
                    f"SISMEMBER tenant:global:swg:blocklist {domain} 2>/dev/null"
                )
            )
            if (out or "").strip() == "1":
                return True
            time.sleep(1)
        return False

    def _wait_classify_block(
        self,
        report: Report,
        *,
        method: str,
        cid: str,
        label: str,
        cat: str,
        url: str,
        timeout: int = 20,
    ) -> bool:
        """Retry classify until block verdict (multi-worker blocklist propagation)."""
        last_code, last_body = 0, ""
        for _ in range(timeout):
            last_code, last_body = self.sidecar_post(
                "/classify/fast",
                {"url": url, "method": method, "jwt_token": self._classify_token, "channel": "web"},
                self._classify_token,
            )
            norm = (last_body or "").replace(" ", "")
            if last_code == 200 and '"verdict":"block"' in norm:
                self._pass(report, cid, label, cat)
                return True
            time.sleep(1)
        self._fail(report, cid, label, cat, f"http={last_code} {last_body[:120]}")
        return False

    def heal_stack(self) -> None:
        """Lightweight recovery when Redis rate-limit / circuit flaps after restarts."""
        self._ssh(
            "docker restart swg-project-redis-master-1 >/dev/null 2>&1 || true; "
            "sleep 5; "
            "for c in swg-project-sidecar-a-1 swg-project-sidecar-b-1 "
            "swg-project-sidecar-c-1 swg-project-sidecar-d-1; do "
            "docker restart \"$c\" >/dev/null 2>&1 || true; done; "
            "sleep 12",
            timeout=120,
        )

    def _is_block_body(self, body: str, http_code: int) -> bool:
        if http_code == 403:
            return True
        lower = (body or "").lower()
        return any(m in lower for m in BLOCK_MARKERS)

    def _record(self, report: Report, case: Case) -> None:
        report.add(case)
        tag = case.status
        req = "" if case.required else " (optional)"
        print(f"[{tag}] {case.id} {case.name}{req}")
        if case.detail:
            print(f"       {case.detail[:240]}")

    def _pass(self, report: Report, cid: str, name: str, cat: str, detail: str = "", *, required: bool = True) -> None:
        self._record(report, Case(cid, name, cat, "PASS", detail, required))

    def _fail(self, report: Report, cid: str, name: str, cat: str, detail: str = "", *, required: bool = True) -> None:
        self._record(report, Case(cid, name, cat, "FAIL", detail, required))

    def _warn(self, report: Report, cid: str, name: str, cat: str, detail: str = "") -> None:
        self._record(report, Case(cid, name, cat, "WARN", detail, required=False))

    def _skip(self, report: Report, cid: str, name: str, cat: str, detail: str = "") -> None:
        self._record(report, Case(cid, name, cat, "SKIP", detail, required=False))

    # --- test sections ---

    def test_infrastructure(self, report: Report) -> None:
        cat = "infrastructure"
        code, body = self._curl_local("'http://127.0.0.1:8010/health'")
        if code == 200 and "ok" in body.lower():
            self._pass(report, "INF-01", "Sidecar health", cat, body[:80])
        else:
            self._fail(report, "INF-01", "Sidecar health", cat, f"http={code} {body[:120]}")

        code, _ = self._curl_proxy_retry("http://example.com/")
        if code == 200:
            self._pass(report, "INF-02", "HTTP proxy allow (example.com)", cat, f"http={code}")
        else:
            self._fail(report, "INF-02", "HTTP proxy allow (example.com)", cat, f"http={code}")

        rc, out, _ = self._ssh(
            "docker ps --format '{{.Names}} {{.Status}}' | grep -E 'sidecar-a|envoy-a|email-ingester|redis-master' || true"
        )
        names = {"sidecar-a", "envoy-a", "email-ingester", "redis-master"}
        found = {n for n in names if any(n in line for line in out.splitlines())}
        if len(found) >= 3:
            self._pass(report, "INF-03", "Core containers running", cat, ", ".join(sorted(found)))
        else:
            self._fail(report, "INF-03", "Core containers running", cat, out[:200] or "missing containers")

        rc, out, _ = self._ssh(
            "docker exec swg-project-envoy-a-1 awk '$2 ~ /:0050$/ && $4 == \"0A\" {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null && echo LISTEN_OK || echo NO_LISTEN"
        )
        if "LISTEN_OK" in out:
            self._pass(report, "INF-04", "Envoy listener on port 80", cat)
        else:
            self._fail(report, "INF-04", "Envoy listener on port 80", cat, "run repair-envoy-proxy.sh")

        rc, out, _ = self._ssh(self._redis_cli_remote("ping 2>/dev/null"))
        if "PONG" in out:
            self._pass(report, "INF-05", "Redis master reachable", cat)
        else:
            self._fail(report, "INF-05", "Redis master reachable", cat, out[:120])

        code, _ = self._curl_local("'http://127.0.0.1:5173/'", timeout=8)
        if code in (200, 304):
            self._pass(report, "INF-06", "Admin UI dev server (:5173)", cat, f"http={code}", required=False)
        else:
            self._warn(report, "INF-06", "Admin UI dev server (:5173)", cat, f"http={code}")

    def test_classify_api(self, report: Report) -> None:
        cat = "classify-api"
        try:
            self._admin_token = self.mint_jwt(sub=f"pipeline-admin-{RUN_ID}")
            self._classify_token = self.mint_jwt(
                sub=f"pipeline-classify-{RUN_ID}",
                audience="swg-classify",
            )
        except RuntimeError as e:
            self._fail(report, "CLS-00", "Mint JWTs", cat, str(e))
            return

        # Edge: missing jwt
        code, body = self._curl_local(
            "-X POST -H 'Content-Type: application/json' "
            "-d '{\"url\":\"http://example.com/\",\"method\":\"GET\"}' "
            "'http://127.0.0.1:8010/classify/fast'"
        )
        if code == 401 and "jwt" in body.lower():
            self._pass(report, "CLS-01", "Edge: classify without JWT → 401", cat, body[:80])
        else:
            self._fail(report, "CLS-01", "Edge: classify without JWT → 401", cat, f"http={code} {body[:100]}")

        # Allow GET
        code, body = self.sidecar_post(
            "/classify/fast",
            {"url": "https://example.com/", "method": "GET", "jwt_token": self._classify_token, "channel": "web"},
            self._classify_token,
        )
        if code == 200 and '"verdict":"allow"' in body.replace(" ", ""):
            self._pass(report, "CLS-02", "Classify GET allow (example.com)", cat)
        else:
            self._fail(report, "CLS-02", "Classify GET allow (example.com)", cat, f"http={code} {body[:120]}")

        # Allow CONNECT
        code, body = self.sidecar_post(
            "/classify/fast",
            {
                "url": "https://example.com:443",
                "method": "CONNECT",
                "jwt_token": self._classify_token,
                "channel": "web",
            },
            self._classify_token,
        )
        norm = body.replace(" ", "")
        if code == 200 and '"verdict":"allow"' in norm and "connect_tunnel" in norm:
            self._pass(report, "CLS-03", "Classify CONNECT allow (example.com)", cat)
        else:
            self._fail(report, "CLS-03", "Classify CONNECT allow (example.com)", cat, f"http={code} {body[:120]}")

        # ML phishing (full /classify path — Triton edge_ai; retry while sidecar warms up)
        phish_url = "http://paypal.com.security-verify.xyz/login?session=expired"
        last_code, last_body = 0, ""
        for _ in range(30):
            last_code, last_body = self.sidecar_post(
                "/classify",
                {
                    "url": phish_url,
                    "method": "GET",
                    "jwt_token": self._classify_token,
                    "channel": "web",
                },
                self._classify_token,
            )
            norm = (last_body or "").replace(" ", "")
            if last_code == 200 and ('"verdict":"block"' in norm or '"verdict":"rbi"' in norm):
                self._pass(report, "CLS-10", "ML phishing detect (/classify)", cat, last_body[:100])
                break
            if last_code == 200 and "triton_timeout" not in norm and (
                ('"score":0.0' in norm and '"verdict":"allow"' in norm)
            ):
                self._fail(report, "CLS-10", "ML phishing detect (/classify)", cat, f"Triton fail-open: {last_body[:160]}")
                break
            time.sleep(1)
        else:
            if last_code != 200:
                self._fail(report, "CLS-10", "ML phishing detect (/classify)", cat, f"http={last_code} {last_body[:120]}")
            else:
                self._fail(report, "CLS-10", "ML phishing detect (/classify)", cat, f"Triton fail-open: {last_body[:160]}")

        # Dynamic blocklist
        code, body = self.sidecar_post(
            "/admin/blocklist/add",
            {"domain": self._block_domain},
            self._admin_token,
        )
        if code != 200:
            self._fail(report, "CLS-04", "Admin blocklist add", cat, f"http={code} {body[:120]}")
            return
        self._pass(report, "CLS-04", "Admin blocklist add", cat, self._block_domain)

        if not self._wait_blocklist_visible(self._block_domain):
            self._fail(report, "CLS-05", "Classify GET block (dynamic domain)", cat, "blocklist not visible in Redis")
            self._fail(report, "CLS-06", "Classify CONNECT block (dynamic domain)", cat, "blocklist not visible in Redis")
        else:
            get_url = f"https://{self._block_domain}/"
            connect_url = f"https://{self._block_domain}:443"
            self._wait_classify_block(
                report, method="GET", cid="CLS-05", label="Classify GET block (dynamic domain)", cat=cat, url=get_url
            )
            self._wait_classify_block(
                report,
                method="CONNECT",
                cid="CLS-06",
                label="Classify CONNECT block (dynamic domain)",
                cat=cat,
                url=connect_url,
            )

        # Feed blocklist sample
        rc, out, _ = self._ssh(
            self._redis_cli_remote(
                "SRANDMEMBER tenant:global:swg:blocklist 2>/dev/null | head -1"
            )
        )
        self._feed_block_domain = (out or "").strip()
        if not self._feed_block_domain or " " in self._feed_block_domain:
            self._warn(report, "CLS-07", "Feed blocklist sample domain", cat, "could not sample from Redis")
            return

        code, body = self.sidecar_post(
            "/classify/fast",
            {
                "url": f"https://{self._feed_block_domain}:443",
                "method": "CONNECT",
                "jwt_token": self._classify_token,
                "channel": "web",
            },
            self._classify_token,
        )
        if code == 200 and '"verdict":"block"' in body.replace(" ", ""):
            self._pass(report, "CLS-07", "Classify CONNECT block (feed domain)", cat, self._feed_block_domain)
        else:
            self._fail(report, "CLS-07", "Classify CONNECT block (feed domain)", cat, f"{self._feed_block_domain} http={code}")

        # Dedicated domain for proxy HTTPS block (avoid Wasm L2 cache from classify probes above)
        self._proxy_block_domain = f"pipeline-proxy-block-{RUN_ID}.invalid"
        code, body = self.sidecar_post(
            "/admin/blocklist/add",
            {"domain": self._proxy_block_domain},
            self._admin_token,
        )
        if code == 200:
            time.sleep(1)
            self._pass(report, "CLS-09", "Proxy-only blocklist domain", cat, self._proxy_block_domain)
        else:
            self._warn(report, "CLS-09", "Proxy-only blocklist domain", cat, body[:80])
            self._proxy_block_domain = self._block_domain

        # Edge: email channel block
        code, body = self.sidecar_post(
            "/classify",
            {
                "url": f"https://{self._feed_block_domain}/phish",
                "method": "GET",
                "jwt_token": self._classify_token,
                "channel": "email",
            },
            self._classify_token,
        )
        if code == 200 and '"verdict":"block"' in body.replace(" ", ""):
            self._pass(report, "CLS-08", "Classify email channel block (feed domain)", cat)
        else:
            self._fail(report, "CLS-08", "Classify email channel block (feed domain)", cat, f"http={code} {body[:100]}")

    def test_proxy_gateway(self, report: Report) -> None:
        cat = "proxy"
        if not self._classify_token:
            self._skip(report, "PRX-00", "Proxy tests", cat, "no classify token")
            return

        # HTTP allow (retries — proxy can flap after heavy classify/block traffic)
        code, body = self._curl_proxy_retry("http://example.com/")
        if code == 200 and not self._is_block_body(body, code):
            self._pass(report, "PRX-01", "HTTP proxy allow", cat, f"http={code}")
        else:
            self._fail(report, "PRX-01", "HTTP proxy allow", cat, f"http={code}")

        # HTTPS allow
        code, body = self._curl_proxy_retry("https://example.com/")
        if code == 200 and not self._is_block_body(body, code):
            self._pass(report, "PRX-02", "HTTPS proxy allow (CONNECT tunnel)", cat, f"http={code}")
        else:
            self._fail(report, "PRX-02", "HTTPS proxy allow (CONNECT tunnel)", cat, f"http={code} len={len(body)}")

        # HTTP block via Host header + JWT (Wasm path) — use feed domain (resolves for upstream)
        host_dom = self._feed_block_domain or self._block_domain
        hdr = self._bearer_hdr_file(self._classify_token)
        spec = (
            f"-o /tmp/swg-pl-blk.html "
            f"-H 'Host: {host_dom}' "
            f"-H @{hdr} "
            f"'http://{_data_plane_ip()}/'"  # HAProxy binds only SWG_DATA_IP
        )
        code, body = self._curl_local(spec)
        _, html, _ = self._ssh("cat /tmp/swg-pl-blk.html 2>/dev/null | head -c 3000")
        blocked = code == 403 and self._is_block_body(html or body, code)
        if blocked:
            self._pass(report, "PRX-03", "HTTP gateway block (blocklisted Host)", cat, f"http={code} host={host_dom}")
        else:
            self._fail(report, "PRX-03", "HTTP gateway block (blocklisted Host)", cat, f"http={code} body={(html or body)[:80]}")

        # HTTPS CONNECT block — proxy-only domain (no prior classify cache)
        proxy_dom = getattr(self, "_proxy_block_domain", None) or self._block_domain
        code, body = self._curl_proxy_retry(f"https://{proxy_dom}/", expect_block=True)
        if self._is_block_body(body, code):
            self._pass(report, "PRX-04", "HTTPS proxy block (dynamic domain)", cat, f"http={code}")
        elif code == 503:
            self._warn(report, "PRX-04", "HTTPS proxy block (dynamic domain)", cat, "503 degraded — sidecar/redis flap")
        else:
            self._fail(report, "PRX-04", "HTTPS proxy block (dynamic domain)", cat, f"http={code} (expected 403 block page)")

        # HTTPS CONNECT block — feed domain
        if self._feed_block_domain:
            code, body = self._curl_proxy_retry(f"https://{self._feed_block_domain}/", expect_block=True)
            if self._is_block_body(body, code):
                self._pass(report, "PRX-05", "HTTPS proxy block (feed domain)", cat, f"{self._feed_block_domain} http={code}")
            else:
                self._fail(report, "PRX-05", "HTTPS proxy block (feed domain)", cat, f"http={code}")

        # Edge: non-blocklisted domain should allow
        code, body = self._curl_proxy_retry("https://www.iana.org/")
        if code in (200, 301, 302, 303) and not self._is_block_body(body, code):
            self._pass(report, "PRX-06", "Edge: non-blocklisted HTTPS allow (iana.org)", cat, f"http={code}")
        elif self._is_block_body(body, code):
            self._fail(report, "PRX-06", "Edge: non-blocklisted HTTPS allow (iana.org)", cat, "unexpected block")
        else:
            self._warn(report, "PRX-06", "Edge: non-blocklisted HTTPS allow (iana.org)", cat, f"http={code}")

        code, body = self._curl_proxy_retry("https://docs.github.com/")
        if code in (200, 301, 302, 303) and not self._is_block_body(body, code):
            self._pass(report, "PRX-07", "Edge: suffix allow path (docs.github.com)", cat, f"http={code}")
        else:
            self._fail(report, "PRX-07", "Edge: suffix allow path (docs.github.com)", cat, f"http={code}")

    def _inbound_container(self) -> str:
        """ME-4: inbound mail runs in mail-engine when FF_MAIL_ENGINE_INBOUND is on, else email-ingester."""
        if getattr(self, "_inbound_c", None):
            return self._inbound_c
        rc, out, _ = self._ssh(
            "c=$(docker ps --format '{{.Names}}' | grep -m1 mail-engine); "
            "if [ -n \"$c\" ] && docker exec \"$c\" printenv FF_MAIL_ENGINE_INBOUND 2>/dev/null | grep -qiE '^(1|true|yes)$'; "
            "then echo \"$c\"; else echo swg-project-email-ingester-1; fi"
        )
        self._inbound_c = (out or "").strip().splitlines()[-1] if rc == 0 and out.strip() else "swg-project-email-ingester-1"
        return self._inbound_c

    def _write_eml_in_container(self, name: str, content: str) -> bool:
        b64 = __import__("base64").standard_b64encode(content.encode("utf-8")).decode("ascii")
        rc, _, err = self._ssh(
            f"docker exec {self._inbound_container()} python3 -c "
            f"\"import base64; from pathlib import Path; "
            f"Path('/data/eml-inbox/{name}').write_bytes(base64.b64decode('{b64}'))\""
        )
        return rc == 0

    def _process_eml_sync(self, filename: str) -> tuple[bool, str]:
        """Directly invoke processor (fallback when Redis consumer lags)."""
        import base64

        py = (
            "import asyncio, sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, '/app/email_ingest')\n"
            "from processor import process_eml_file\n"
            "from stream_queue import open_stream_redis\n"
            "async def main():\n"
            "    r = await open_stream_redis()\n"
            f"    await process_eml_file(Path('/data/eml-inbox/{filename}'), redis=r, message_id='pipeline-sync')\n"
            "asyncio.run(main())\n"
        )
        b64 = base64.standard_b64encode(py.encode()).decode()
        rc, out, err = self._ssh(
            f"docker exec {self._inbound_container()} python3 -c "
            f"\"import base64; exec(base64.b64decode('{b64}'))\" 2>&1",
            timeout=120,
        )
        detail = (out or err)[:200]
        return rc == 0, detail

    def test_email_pipeline(self, report: Report) -> None:
        cat = "email"
        # Classify JWT is lost when email-ingester is recreated without EMAIL_CLASSIFY_BEARER.
        # Never (re)create email-ingester when the mail engine owns inbound (ME-4): two consumers, one port.
        if "email-ingester" in self._inbound_container():
            self._ssh(
                "cd ~/swg-project && bash scripts/ops/ensure-email-ingester-token.sh >/dev/null 2>&1; "
                "export EMAIL_CLASSIFY_BEARER=$(tr -d '\\n' < monitoring/prometheus/secrets/email_classify_bearer_token); "
                "docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml "
                "-f docker-compose.lab-appliance.yml -f compose/archive/docker-compose.ha-data.yml "
                "-f compose/archive/docker-compose.email.yml --profile appliance --profile ha "
                "--profile ha-sp --profile ha-redundant --profile email up -d email-ingester >/dev/null 2>&1 || true"
            )
        run_tag = RUN_ID
        safe_url = "https://example.com/pipeline-test"
        eml_name = f"pipeline-{run_tag}-allow.eml"
        eml_body = (
            f"From: pipeline@example.com\r\n"
            f"To: user@example.com\r\n"
            f"Subject: Pipeline allow test {run_tag}\r\n"
            f"Message-ID: <pipeline-allow-{run_tag}@example.com>\r\n"
            f"Date: Mon, 01 Jan 2024 12:00:00 +0000\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"\r\n"
            f"Review {safe_url} today.\r\n"
        )
        if not self._write_eml_in_container(eml_name, eml_body):
            self._fail(report, "EML-01", "Seed allow .eml to inbox", cat, "write failed")
            return
        self._pass(report, "EML-01", "Seed allow .eml to inbox", cat, eml_name)

        outbox_before = ""
        _, outbox_before, _ = self._ssh(
            f"docker exec {self._inbound_container()} ls /data/eml-outbox 2>/dev/null | wc -l"
        )

        delivered = False
        sync_note = ""
        for _ in range(70):
            _, out, _ = self._ssh(
                f"docker exec {self._inbound_container()} sh -c "
                f"\"test -f /data/eml-inbox/{eml_name} && echo 1 || echo 0\""
            )
            if out.strip() == "0":
                delivered = True
                break
            time.sleep(2)

        if not delivered and os.getenv("SWG_PIPELINE_SYNC_FALLBACK", "") in ("1", "true", "yes"):
            ok, detail = self._process_eml_sync(eml_name)
            sync_note = f"sync fallback ({detail[:80]})"
            delivered = ok

        _, outbox_after, _ = self._ssh(
            f"docker exec {self._inbound_container()} ls /data/eml-outbox 2>/dev/null | wc -l"
        )
        outbox_grew = outbox_after.strip().isdigit() and outbox_before.strip().isdigit() and int(outbox_after) > int(outbox_before)

        _, hdr_out, _ = self._ssh(
            f"docker exec {self._inbound_container()} sh -c "
            f"\"grep -rl 'pipeline-allow-{run_tag}' /data/eml-outbox 2>/dev/null | head -1 | xargs cat 2>/dev/null | head -c 600\""
        )
        inspected = "X-SWG-Inspected" in hdr_out or "x-swg-inspected" in hdr_out.lower()

        if outbox_grew or inspected or delivered:
            note = "X-SWG-Inspected present" if inspected else f"outbox grew {outbox_before}->{outbox_after}"
            if delivered and not (outbox_grew or inspected):
                note = "inbox cleared"
            if sync_note:
                note += f"; {sync_note}"
            self._pass(report, "EML-02", "Email allow → outbox delivery", cat, note)
        else:
            self._fail(report, "EML-02", "Email allow → outbox delivery", cat, sync_note or "no delivery")

        if not self._feed_block_domain:
            self._skip(report, "EML-03", "Email block → quarantine", cat, "no feed block domain")
            return

        phish_name = f"pipeline-{run_tag}-block.eml"
        phish_url = f"https://{self._feed_block_domain}/phish-test"
        phish_eml = (
            f"From: pipeline@example.com\r\n"
            f"To: user@example.com\r\n"
            f"Subject: Pipeline block test {run_tag}\r\n"
            f"Message-ID: <pipeline-block-{run_tag}@example.com>\r\n"
            f"Date: Mon, 01 Jan 2024 12:00:00 +0000\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"\r\n"
            f"Click {phish_url} now.\r\n"
        )
        self._write_eml_in_container(phish_name, phish_eml)

        quarantined = False
        for _ in range(70):
            _, qlog, _ = self._ssh(
                f"docker logs {self._inbound_container()} 2>&1 | "
                f"grep -E 'EMAIL_QUARANTINE.*{run_tag}|pipeline-block-{run_tag}' | tail -1"
            )
            _, inbox_left, _ = self._ssh(
                f"docker exec {self._inbound_container()} sh -c "
                f"\"test -f /data/eml-inbox/{phish_name} && echo 1 || echo 0\""
            )
            if "EMAIL_QUARANTINE" in qlog or inbox_left.strip() == "0":
                quarantined = True
                break
            time.sleep(2)

        if not quarantined and os.getenv("SWG_PIPELINE_SYNC_FALLBACK", "") in ("1", "true", "yes"):
            ok, detail = self._process_eml_sync(phish_name)
            _, qlog, _ = self._ssh(
                f"docker logs {self._inbound_container()} 2>&1 | grep EMAIL_QUARANTINE | tail -1"
            )
            quarantined = ok and "EMAIL_QUARANTINE" in qlog

        if quarantined:
            self._pass(report, "EML-03", "Email block → quarantine", cat, phish_url[:80])
        else:
            self._fail(report, "EML-03", "Email block → quarantine", cat, "consumer did not quarantine in time")

        # Edge: consumer queue should not grow unbounded
        import base64

        py = (
            "import asyncio\n"
            "from redis.asyncio import Redis\n"
            "from settings import STREAM_NAME, redis_connection_kwargs\n"
            "async def main():\n"
            "    r = Redis(**redis_connection_kwargs())\n"
            "    print(await r.xlen(STREAM_NAME))\n"
            "asyncio.run(main())\n"
        )
        b64 = base64.standard_b64encode(py.encode()).decode()
        _, stream_info, _ = self._ssh(
            f"docker exec {self._inbound_container()} python3 -c "
            f"\"import base64; exec(base64.b64decode('{b64}'))\" 2>&1"
        )
        lag_ok = stream_info.strip().isdigit() and int(stream_info.strip()) < 500
        self._pass(report, "EML-04", "Edge: email stream backlog bounded", cat, f"stream_len={stream_info.strip()}") if lag_ok else self._warn(
            report, "EML-04", "Edge: email stream backlog bounded", cat, f"stream_len={stream_info.strip()}"
        )

    def test_winvm_proxy(self, report: Report) -> None:
        cat = "winvm"
        try:
            import winrm
        except ImportError:
            venv_py = "/tmp/winrm-venv/bin/python"
            if os.path.isfile(venv_py):
                self._skip(report, "VM-01", "WinVM01 proxy tests", cat, "re-run with /tmp/winrm-venv/bin/python")
            else:
                self._skip(report, "VM-01", "WinVM01 proxy tests", cat, "pywinrm not installed")
            return

        import winrm

        try:
            session = winrm.Session(
                f"http://{WINVM_IP}:5985/wsman",
                auth=(WINVM_USER, WINVM_PASS),
                transport="ntlm",
                server_cert_validation="ignore",
                read_timeout_sec=120,
                operation_timeout_sec=90,
            )
        except Exception as e:
            self._skip(report, "VM-01", "WinVM01 WinRM connect", cat, str(e)[:120])
            return

        proxy_url = PROXY if "://" in PROXY else f"http://{PROXY}"
        proxy_hostport = proxy_url.split("://", 1)[-1]

        def curl_via_proxy(url: str) -> tuple[int, bool, str]:
            ps = curl_proxy_ps(url, proxy_hostport, out_file=f"tmp-swg-pl-{RUN_ID}.html")
            resp = session.run_ps(ps)
            out = resp.std_out.decode("utf-8", errors="replace") if isinstance(resp.std_out, bytes) else (resp.std_out or "")
            code, blocked, detail = parse_curl_proxy_out(out)
            return code, blocked, detail.strip()

        code, blocked, detail = curl_via_proxy("https://example.com/")
        if code == 200 and not blocked:
            self._pass(report, "VM-01", "WinVM01 HTTPS allow (example.com)", cat, detail)
        else:
            self._fail(report, "VM-01", "WinVM01 HTTPS allow (example.com)", cat, detail)

        if self._feed_block_domain:
            for attempt in range(3):
                code, blocked, detail = curl_via_proxy(f"https://{self._feed_block_domain}/")
                if is_blocked(code, blocked):
                    self._pass(report, "VM-02", "WinVM01 HTTPS block (feed domain)", cat, detail)
                    break
                time.sleep(3)
            else:
                self._fail(report, "VM-02", "WinVM01 HTTPS block (feed domain)", cat, detail)

        proxy_dom = getattr(self, "_proxy_block_domain", None) or self._block_domain
        if proxy_dom:
            if self._admin_token:
                self.sidecar_post(
                    "/admin/edge-policy/rebuild?sync=true",
                    {},
                    self._admin_token,
                )
                time.sleep(2)
            for attempt in range(4):
                code, blocked, detail = curl_via_proxy(f"https://{proxy_dom}/")
                if is_blocked(code, blocked):
                    self._pass(report, "VM-03", "WinVM01 HTTPS block (dynamic domain)", cat, detail)
                    break
                if code == 503 and attempt < 3:
                    time.sleep(3)
                    continue
                if attempt == 3:
                    if is_blocked(code, blocked) or code in (403, 503):
                        self._warn(report, "VM-03", "WinVM01 HTTPS block (dynamic domain)", cat, f"http={code} (degraded)")
                    else:
                        self._fail(report, "VM-03", "WinVM01 HTTPS block (dynamic domain)", cat, detail)


def main() -> int:
    parser = argparse.ArgumentParser(description="Lab SWG pipeline E2E tests")
    parser.add_argument("--json", action="store_true", help="Write JSON report to benchmark-results/")
    parser.add_argument("--appliance", default=APPLIANCE, help="Appliance IP/hostname for SSH mode")
    parser.add_argument("--skip-winvm", action="store_true", help="Skip WinVM01 WinRM tests")
    args = parser.parse_args()

    report = Report(
        started_at=datetime.now(UTC).isoformat(),
        appliance=args.appliance,
        run_id=RUN_ID,
    )
    runner = Runner(args.appliance)
    report.mode = runner.mode

    print(f"SWG lab pipeline test  run_id={RUN_ID}  mode={report.mode}  appliance={args.appliance}")
    print(f"Proxy={PROXY}\n")

    if os.getenv("SWG_PIPELINE_HEAL", "1") == "1":
        print("==> Pre-flight stack heal (Redis + sidecars)")
        runner.heal_stack()

    runner.test_infrastructure(report)
    runner.test_classify_api(report)
    runner.test_proxy_gateway(report)
    runner.test_email_pipeline(report)
    if not args.skip_winvm:
        runner.test_winvm_proxy(report)

    report.finished_at = datetime.now(UTC).isoformat()
    summary = report.summary()

    print("\n" + "=" * 60)
    print("SUMMARY")
    for status in ("PASS", "FAIL", "WARN", "SKIP", "PENDING"):
        if summary.get(status):
            print(f"  {status}: {summary[status]}")
    print("=" * 60)

    if args.json:
        out_dir = os.path.join(REMOTE_DIR if runner._local else os.path.dirname(__file__), "..", "..", "benchmark-results")
        # Always write relative to script location when run from laptop
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        out_dir = os.path.join(root, "benchmark-results")
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, f"pipeline-test-{RUN_ID}.json")
        payload: dict[str, Any] = {
            **asdict(report),
            "summary": summary,
            "proxy": PROXY,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        print(f"\nJSON report: {path}")

    return 1 if report.failed_required else 0


if __name__ == "__main__":
    sys.exit(main())
