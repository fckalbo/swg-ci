"""Live (real Docker, real uids): a CA activation by the non-root certificate manager reaches the
TLS bump's copy, on a tree owned exactly as the stack start leaves it (W2-PF3 round 2).

1. A root container runs the stack-prepare steps that own certs/ (prep_fix_nonroot_ownership,
   prep_tls_bump_ca, prep_envoy_certs) from this checkout's library: a first start.
2. The cert-rotator image runs the real activation code (certmgmt.ca_lifecycle start + confirm)
   as uid 10004, as on the appliance.
3. Checked as root: the live CA is the new one, certs/tls-bump holds the new certificate and key
   and nothing of the old CA, no staging file is left; as uid 10003 (the bump) the key is
   readable, as uid 10005 (the sidecar) it is not.
4. The same activation on a folder set up the way the stack start did before this fix (10003's,
   0750, not writable by the manager) fails with an error, and changes nothing: the live CA, the
   bump's copy and the staged CA stay as they were (no half-activated CA).

The image only provides Python and `cryptography`; the code is this checkout's (mounted read-only
at /scripts, as compose mounts it). Nothing is pulled, the containers have no network, every file
the test made is removed by a root container at the end.
AMASTAN_REQUIRE_LIVE=1 makes a missing Docker or image a failure instead of a skip.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))
REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"
ROT, BUMP, SIDE = 10004, 10003, 10005


def _unavailable(reason: str) -> None:
    if REQUIRE:
        pytest.fail(reason)
    pytest.skip(reason)


def _run(*argv: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(list(argv), capture_output=True, text=True, timeout=180, input=stdin)


def _image() -> str:
    want = os.environ.get("AMASTAN_CERT_ROTATOR_IMAGE", "")
    if want:
        return want
    r = _run("docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "amastan/cert-rotator")
    tags = [t for t in r.stdout.split() if t and not t.endswith(":<none>")]
    return tags[0] if tags else ""


class Box:
    def __init__(self, base: Path, image: str) -> None:
        self.base, self.image = base, image
        self.opt = base / "opt"
        self.certs = self.opt / "certs"

    def docker(self, user: str, *argv: str, mount: str | None = None, stdin: str | None = None):
        vols = ["-v", f"{mount or self.opt}:/opt/amastan", "-v", f"{ROOT / 'scripts'}:/scripts:ro"]
        return _run("docker", "run", "--rm", "-i", "--pull", "never", "--network", "none",
                    "--user", user, *vols, "--entrypoint", argv[0], self.image, *argv[1:], stdin=stdin)

    def stack_start(self, extra: str = "") -> None:
        script = textwrap.dedent(
            """\
            set -euo pipefail
            ROOT=/opt/amastan
            # Ruling W9-1 GATE-EXEC: AMASTAN_STACK_PREPARE_DIR is test-gated; this throwaway
            # container is the disposable test machine, so it carries the marker.
            install -D -m 0644 -o root -g root /dev/null /etc/amastan/disposable-vm-test
            export AMASTAN_STACK_PREPARE_DIR=/scripts/appliance/stack-prepare
            log() { printf '%s\\n' "$*"; }
            die() { printf 'DIE %s\\n' "$*" >&2; exit 1; }
            source /scripts/appliance/stack-prepare/lib-stack-prepare.sh
            prep_fix_nonroot_ownership
            prep_tls_bump_ca
            prep_envoy_certs
            """
        ) + extra
        r = self.docker("0:0", "bash", "-s", stdin=script)
        assert r.returncode == 0, r.stdout + r.stderr

    def rotator(self, code: str) -> dict:
        prog = textwrap.dedent(
            """\
            import json, sys, traceback
            sys.path.insert(0, "/scripts/runtime")
            from pathlib import Path
            from certmgmt import ca_lifecycle as c
            crt, key = Path("/opt/amastan/certs/ca.crt"), Path("/opt/amastan/certs/ca.key")
            out = {}
            try:
            """
        ) + textwrap.indent(code, "    ") + textwrap.dedent(
            """\
            except Exception as e:
                out["error_type"] = type(e).__name__
                out["error"] = str(e)
            print(json.dumps(out))
            """
        )
        r = self.docker(f"{ROT}:{ROT}", "python3", "-", stdin=prog)
        assert r.returncode == 0, r.stdout + r.stderr
        return json.loads(r.stdout.strip().splitlines()[-1])

    def look(self) -> dict:
        prog = textwrap.dedent(
            """\
            import hashlib, json, os, sys
            sys.path.insert(0, "/scripts/runtime")
            from certmgmt.ca_store import fingerprint_sha256, load_pem_cert
            c = "/opt/amastan/certs"
            def fp(p):
                return fingerprint_sha256(load_pem_cert(__import__("pathlib").Path(p)))
            def h(p):
                return hashlib.sha256(open(p, "rb").read()).hexdigest()
            def st(p):
                s = os.stat(p)
                return [s.st_uid, s.st_gid, oct(s.st_mode & 0o7777)]
            b = c + "/tls-bump"
            print(json.dumps({
                "ca_fp": fp(c + "/ca.crt"), "ca_key": h(c + "/ca.key"),
                "bump_fp": fp(b + "/ca.crt"), "bump_key": h(b + "/ca.key"),
                "bump_names": sorted(os.listdir(b)),
                "bump_dir": st(b), "bump_key_st": st(b + "/ca.key"), "bump_crt_st": st(b + "/ca.crt"),
                "envoy_ca_fp": fp(c + "/envoy/ca.crt"),
            }))
            """
        )
        r = self.docker("0:0", "python3", "-", stdin=prog)
        assert r.returncode == 0, r.stdout + r.stderr
        return json.loads(r.stdout.strip().splitlines()[-1])

    def readable_as(self, uid: int) -> bool:
        r = _run("docker", "run", "--rm", "--pull", "never", "--network", "none", "--user", f"{uid}:{uid}",
                 "-v", f"{self.certs / 'tls-bump'}:/certs:ro", "--entrypoint", "cat", self.image, "/certs/ca.key")
        return r.returncode == 0

    def remove(self) -> None:
        _run("docker", "run", "--rm", "--pull", "never", "--network", "none", "--user", "0:0",
             "-v", f"{self.base}:/t", "--entrypoint", "sh", self.image, "-c", "rm -rf /t/opt")


@pytest.fixture()
def box(tmp_path: Path):
    if not REQUIRE:
        pytest.skip("set AMASTAN_REQUIRE_LIVE=1 to run this live Docker test")
    if not shutil.which("docker"):
        _unavailable("docker not available")
    image = _image()
    if not image or _run("docker", "image", "inspect", image).returncode:
        _unavailable("no amastan/cert-rotator image in the local store (never pulled by this test)")
    from certmgmt.crypto import generate_ca_pem, issue_leaf_pem

    b = Box(tmp_path, image)
    b.certs.mkdir(parents=True)
    pem, key = generate_ca_pem(common_name="Active CA", valid_days=30, key_size=2048)
    (b.certs / "ca.crt").write_text(pem)
    (b.certs / "ca.key").write_text(key)
    leaf, leaf_key = issue_leaf_pem("swg.local", b.certs / "ca.crt", b.certs / "ca.key", validity_days=30)
    (b.certs / "server.crt").write_text(leaf)
    (b.certs / "server.key").write_text(leaf_key)
    for p in (b.base, b.opt, b.certs):
        os.chmod(p, 0o755)
    try:
        yield b
    finally:
        b.remove()


STAGE_AND_CONFIRM = """\
out["staged"] = c.start_ca_rotation(ca_cert=crt, ca_key=key, body={"common_name": "Next CA", "key_size": 2048})["fingerprint_sha256"]
out["confirmed"] = c.confirm_ca_rotation(ca_cert=crt, ca_key=key)["fingerprint_sha256"]
"""


def test_first_start_then_activation_by_the_rotator_reaches_the_bump(box: Box) -> None:
    box.stack_start()
    before = box.look()
    assert before["bump_fp"] == before["ca_fp"]
    res = box.rotator(STAGE_AND_CONFIRM)
    assert "error" not in res, f"the CA activation failed as uid {ROT}: {res}"
    after = box.look()
    assert after["ca_fp"] == res["confirmed"] == res["staged"] != before["ca_fp"]
    assert after["bump_fp"] == after["ca_fp"], "certs/tls-bump/ca.crt is not the new CA"
    assert after["bump_key"] == after["ca_key"], "certs/tls-bump/ca.key is not the new CA key"
    assert after["bump_key"] != before["bump_key"] and after["bump_fp"] != before["bump_fp"], "the old CA is still in the bump's copy"
    assert after["envoy_ca_fp"] == after["ca_fp"]
    assert after["bump_names"] == ["ca.crt", "ca.key"], after["bump_names"]
    assert after["bump_dir"] == [ROT, BUMP, "0o2750"], after["bump_dir"]
    assert after["bump_key_st"] == [ROT, BUMP, "0o440"], after["bump_key_st"]
    assert after["bump_crt_st"][1:] == [BUMP, "0o444"], after["bump_crt_st"]
    assert box.readable_as(BUMP), "the TLS bump (uid 10003) cannot read the new CA key"
    assert not box.readable_as(SIDE), "another uid (10005) can read the bump's CA key"


def test_activation_that_cannot_write_the_bump_copy_fails_and_changes_nothing(box: Box) -> None:
    # The folder as the stack start left it before this fix: the bump's own, 0750.
    box.stack_start(
        extra=f"chown -R {BUMP}:{BUMP} /opt/amastan/certs/tls-bump\n"
        "chmod 0750 /opt/amastan/certs/tls-bump\n"
    )
    before = box.look()
    res = box.rotator(STAGE_AND_CONFIRM + 'out["state"] = c.rotation_state(crt)["status"]\n')
    assert res.get("error_type") == "CaActivationError", res
    assert "tls-bump" in res["error"] and "not activated" in res["error"], res["error"]
    state = box.rotator('out["state"] = c.rotation_state(crt)["status"]\nout["staged"] = c.staged_ca_path(crt).is_file()\n')
    after = box.look()
    assert after["ca_fp"] == before["ca_fp"] and after["ca_key"] == before["ca_key"], "the live CA changed: half-activated"
    assert after["bump_fp"] == before["bump_fp"] and after["bump_names"] == before["bump_names"]
    assert after["envoy_ca_fp"] == before["envoy_ca_fp"]
    assert state == {"state": "pending_confirm", "staged": True}, state


# ---------- W2-PF11 (proof attempt 4, K12): the activation drill, extended ----------
#
# On the same box-owned tree, with the real uids: the :8443 file, the public copy, Goblin's
# certificate and the signed next-CA order. Before confirm the :8443 leaf verifies against the old
# CA only; after it against the new CA only, same file (inode); the public copy is the new CA; the
# certificate manager wrote its marker; the root-side step (amastan-ca-activated, run as root with
# a stub docker that records what it is asked) re-signs Goblin's certificate under the new CA,
# restarts goblin-control and goblin-proxy and reloads HAProxy. During staging, the staged CA as
# the sidecar publishes it is a signed next-CA order.

FILES = ROOT / "packaging" / "image" / "files"

STUB_DOCKER = r"""#!/usr/bin/env bash
echo "$*" >>/opt/amastan/stub-docker.log
case "$1" in
  compose) shift; while [[ $# -gt 0 ]]; do case "$1" in -p|-f) shift 2 ;; ps) shift; break ;; *) shift ;; esac; done
    [[ ${1:-} == -q ]] && shift; for s in "$@"; do echo "cid-$s"; done ;;
  inspect) echo "2020-01-01T00:00:00.000000000Z" ;;
  restart) echo "RESTART $2" >>/opt/amastan/stub-events.log ;;
  kill) echo "RELOAD $4" >>/opt/amastan/stub-events.log ;;
  *) exit 1 ;;
esac
"""


def _root_step_image(box: "Box") -> str:
    """An image with bash, openssl and python3 to run the root-side step (the host has them)."""
    cands = [os.environ.get("AMASTAN_ROOT_STEP_IMAGE", ""), box.image]
    r = _run("docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "amastan/sidecar")
    cands += [t for t in r.stdout.split() if t and not t.endswith(":<none>")]
    for img in [c for c in cands if c]:
        probe = _run("docker", "run", "--rm", "--pull", "never", "--network", "none", "--user", "0:0",
                     "--entrypoint", "sh", img, "-c", "command -v openssl && command -v bash && command -v python3")
        if probe.returncode == 0:
            return img
    _unavailable("no local image with bash, openssl and python3 to run the root-side step")
    return ""


def _issue(box: "Box", cn: str, *, ip: str | None, dns: list[str], days: int = 365) -> tuple[str, str]:
    from certmgmt.crypto import issue_leaf_pem

    return issue_leaf_pem(cn, box.certs / "ca.crt", box.certs / "ca.key", dns_sans=dns,
                          ip_sans=[ip] if ip else [], validity_days=days, organization="AI-SWG")


LOOK_8443 = """\
import json, os, sys
sys.path.insert(0, "/scripts/runtime")
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert
c = Path("/opt/amastan/certs")
def first_cert(p):
    t = p.read_text(); i = t.index("-----BEGIN CERTIFICATE-----"); j = t.index("-----END CERTIFICATE-----", i) + 25
    return x509.load_pem_x509_certificate(t[i:j].encode())
def by(leaf, ca_path):
    ca = load_pem_cert(ca_path)
    try:
        ca.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), leaf.signature_hash_algorithm)
        return leaf.issuer == ca.subject
    except Exception:
        return False
leaf = first_cert(c / "sidecar-8443.pem")
g = Path("/opt/amastan/etc-goblin/tls.crt")
out = {
    "ino": os.stat(c / "sidecar-8443.pem").st_ino,
    "by_live": by(leaf, c / "ca.crt"),
    "by_old": by(leaf, Path("/opt/amastan/old-ca.crt")),
    "public_fp": fingerprint_sha256(load_pem_cert(c / "public" / "ca.crt")),
    "live_fp": fingerprint_sha256(load_pem_cert(c / "ca.crt")),
    "marker": json.loads((c / ".ca-rotate" / "activated").read_text()) if (c / ".ca-rotate" / "activated").exists() else None,
    "goblin_by_live": by(x509.load_pem_x509_certificate(g.read_bytes()), c / "ca.crt") if g.exists() else None,
    "staged_pem": (c / ".ca-rotate" / "ca.crt.new").read_text() if (c / ".ca-rotate" / "ca.crt.new").exists() else "",
}
print(json.dumps(out))
"""


def test_activation_drill_moves_8443_public_and_goblin_and_publishes_the_next_order(box: Box) -> None:
    import asyncio
    import hashlib

    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding

    sys.path.insert(0, str(ROOT))
    from sidecar.app.pilot import software_signing as sw  # noqa: E402

    # :8443 under the old CA, Goblin's certificate under the old CA, a copy of the old CA to check.
    chain, key = _issue(box, "10.0.3.15", ip="10.0.3.15", dns=["swg-sidecar.local"])
    (box.certs / "sidecar-8443.pem").write_text(key + chain)
    os.chmod(box.certs / "sidecar-8443.pem", 0o644)
    (box.opt / "old-ca.crt").write_bytes((box.certs / "ca.crt").read_bytes())
    gob = box.opt / "etc-goblin"
    gob.mkdir()
    gchain, gkey = _issue(box, "goblin-hop", ip="10.0.3.15", dns=["goblin-control"])
    (gob / "tls.crt").write_text(gchain.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")
    (gob / "tls.key").write_text(gkey)
    (box.opt / "runtime.env").write_text("SWG_COMPOSE_CMD='/stub/docker compose -p proj -f docker-compose.yml'\n")
    stub = box.base / "stub"
    stub.mkdir()
    (stub / "docker").write_text(STUB_DOCKER)
    os.chmod(stub / "docker", 0o755)
    box.stack_start(extra="prep_public_certs\n")

    def look() -> dict:
        r = box.docker("0:0", "python3", "-", stdin=LOOK_8443)
        assert r.returncode == 0, r.stdout + r.stderr
        return json.loads(r.stdout.strip().splitlines()[-1])

    before = look()
    assert before["by_live"] and before["by_old"], "fixture: :8443 not on the old (live) CA"

    # Staging: the staged CA, as the sidecar hands it to agents, is a box-signed next-CA order.
    box.rotator('out["staged"] = c.start_ca_rotation(ca_cert=crt, ca_key=key, body={"common_name": "Next CA", "key_size": 2048})["fingerprint_sha256"]\n')
    staged_pem = look()["staged_pem"]
    assert "BEGIN CERTIFICATE" in staged_pem, "no staged CA"
    box_key = Ed25519PrivateKey.generate()
    from sidecar.app.pilot import desired_state as ds

    async def order() -> dict:
        import sidecar.app.certificates as certs

        orig_live, orig_staged = certs.load_trust_material, certs.staged_ca_for_agents
        certs.load_trust_material = lambda: {"ca_fingerprint": before["live_fp"], "ca_cert_pem": (box.opt / "old-ca.crt").read_text()}

        async def staged():
            return staged_pem

        certs.staged_ca_for_agents = staged
        try:
            return sw.sign_trust(await ds._trust_with_next(), box_key.sign)
        finally:
            certs.load_trust_material, certs.staged_ca_for_agents = orig_live, orig_staged

    trust = asyncio.run(order())
    nxt = trust["next_ca"]
    assert nxt["ca_cert_pem"] == staged_pem
    der = _x509.load_pem_x509_certificate(staged_pem.encode()).public_bytes(Encoding.DER)
    assert nxt["ca_sha256"] == hashlib.sha256(der).hexdigest()
    import base64

    box_key.public_key().verify(base64.b64decode(nxt["signature"]), sw.trust_next_message(staged_pem))
    assert look()["by_old"], ":8443 changed before confirm"

    # Confirm as the certificate manager.
    res = box.rotator('out["confirmed"] = c.confirm_ca_rotation(ca_cert=crt, ca_key=key)["fingerprint_sha256"]\n')
    assert "error" not in res, res
    after = look()
    assert after["live_fp"] == res["confirmed"] != before["live_fp"]
    assert after["by_live"] and not after["by_old"], ":8443 is not re-issued under the new CA"
    assert after["ino"] == before["ino"], ":8443 written as a new file (HAProxy's file mount keeps the old one)"
    assert after["public_fp"] == after["live_fp"], "certs/public still hands out the old CA"
    assert after["marker"] and after["marker"]["event"] == "ca_activated" and after["marker"]["fingerprint_sha256"] == after["live_fp"]
    assert after["goblin_by_live"] is False, "fixture: Goblin already on the new CA"

    # The root-side step the marker starts on the host (here: root, a stub docker).
    img = _root_step_image(box)
    r = _run("docker", "run", "--rm", "-i", "--pull", "never", "--network", "none", "--user", "0:0",
             "-v", f"{box.opt}:/opt/amastan", "-v", f"{ROOT / 'scripts'}:/scripts:ro", "-v", f"{FILES}:/files:ro",
             "-v", f"{stub}:/stub:ro", "-e", "AMASTAN_STACK_ROOT=/opt/amastan",
             "-e", "AMASTAN_STACK_RUNTIME=/opt/amastan/runtime.env", "-e", "AMASTAN_STACK_DOCKER=/stub/docker",
             "-e", "GOBLIN_PROD_DIR=/opt/amastan/etc-goblin", "-e", "AMASTAN_CA_FOLLOWERS_STATE_DIR=/opt/amastan/run",
             "-e", "AMASTAN_STACK_PREPARE_LIB=/scripts/appliance/stack-prepare/lib-stack-prepare.sh",
             "-e", "AMASTAN_STACK_PREPARE_DIR=/scripts/appliance/stack-prepare", "-e", "TMPDIR=/opt/amastan",
             # W9-SEC1: the library's fixed interpreter is /usr/bin/python3 (the host's); this image
             # has its own python3 on PATH, named here (test-gated, honoured under the marker).
             "-e", "AMASTAN_STACK_PYTHON=python3",
             # Ruling W9-1 GATE-EXEC: the throwaway container carries the disposable-VM marker.
             "--entrypoint", "bash", img, "-c",
             "install -D -m 0644 -o root -g root /dev/null /etc/amastan/disposable-vm-test && exec bash /files/amastan-ca-activated")
    assert r.returncode == 0, r.stdout + r.stderr
    lines = [ln for ln in (r.stdout + r.stderr).splitlines() if ln.strip()]
    assert len(lines) == 1 and lines[0].startswith("amastan-ca-activated: Goblin certificate re-signed"), lines
    assert look()["goblin_by_live"] is True, "Goblin's certificate not re-signed under the new CA"
    ev = box.docker("0:0", "cat", "/opt/amastan/stub-events.log").stdout.split("\n")
    assert "RESTART cid-goblin-control" in ev and "RESTART cid-goblin-proxy" in ev, ev
    assert "RELOAD cid-haproxy" in ev, ev
    print(lines[0])
