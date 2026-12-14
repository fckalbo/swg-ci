"""Live: the Admin UI picks up a new HTTPS certificate by itself (W2-K2: nobody restarts it now).

The real entrypoint (admin-ui/docker-entrypoint.sh) and the real nginx templates run in a locally
built Admin UI image. The certificate and key are then replaced by rename, as the certificate
manager does.

It proves:
- a pair replaced within one second, with the old timestamps kept, is still loaded (a watcher
  that compares one-second timestamps would miss it for ever);
- a certificate whose key has not arrived yet is not loaded, and the old pair stays served;
- once the key arrives the new pair is served; nginx is the same process throughout.

Needs Docker, a local `amastan/admin-ui` image (no pull) and a private network in
10.213.0.0/16. AMASTAN_REQUIRE_LIVE=1 makes a missing tool a failure instead of a skip.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/scripts"))

import live_tls_helpers as h  # noqa: E402

UI = ROOT / "admin-ui"


def _unavailable(reason: str) -> None:
    if h.REQUIRE:
        pytest.fail(reason)
    pytest.skip(reason)


def _admin_ui_image() -> str | None:
    forced = os.environ.get("AMASTAN_ADMIN_UI_IMAGE")
    if forced:
        return forced if h.image_present(forced) else None
    out = h.run("docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "amastan/admin-ui", check=False)
    images = [line for line in out.stdout.split() if line and not line.endswith(":<none>")]
    return images[0] if images else None  # docker lists the newest first


def _replace_pair(certs: Path, crt: Path | None, key: Path | None, *, keep_times_of: Path | None = None) -> None:
    """Rename new files into place; optionally give them the timestamps of the old ones."""
    for src, dst in ((crt, certs / "admin-ui.crt"), (key, certs / "admin-ui.key")):
        if src is None:
            continue
        old = dst.stat() if keep_times_of is not None else None
        stage = certs / f".stage.{dst.name}"
        shutil.copyfile(src, stage)
        os.chmod(stage, 0o644 if dst.suffix == ".crt" else 0o600)
        if old is not None:
            os.utime(stage, ns=(old.st_atime_ns, old.st_mtime_ns))
        os.replace(stage, dst)


def test_the_admin_ui_serves_a_replaced_certificate_without_a_restart() -> None:
    if not shutil.which("docker") or not shutil.which("openssl"):
        _unavailable("docker and openssl are needed")
    image = _admin_ui_image()
    if not image:
        _unavailable("no local amastan/admin-ui image (build one: scripts/release/build-images.sh --only admin-ui)")

    tag = f"w2k2-ui-{os.getpid()}"
    name = f"{tag}-nginx"
    net = None
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR") or None) as tmp:
        work = Path(tmp)
        os.chmod(work, 0o755)
        certs, made = work / "certs", work / "made"
        certs.mkdir()
        made.mkdir()
        os.chmod(certs, 0o755)
        try:
            net, prefix = h.create_network(tag)
            ip = f"{prefix}.20"
            ca_crt, ca_key = h.make_ca(made)
            a, b, c = (h.make_leaf(made, n, ca_crt, ca_key, ip) for n in ("ui-a", "ui-b", "ui-c"))
            _replace_pair(certs, *a)
            entry = work / "admin-ui-entrypoint"   # the image build makes it executable; so do we
            shutil.copyfile(UI / "docker-entrypoint.sh", entry)
            os.chmod(entry, 0o755)
            r = h.run(
                "docker", "run", "-d", "--name", name, "--network", net, "--ip", ip, "--pull", "never",
                "--memory", "256m",
                "-e", "ADMIN_UI_SCHEME=https", "-e", f"SWG_MGMT_IP={ip}",
                "-v", f"{certs}:/certs:ro",
                "-v", f"{entry}:/usr/local/bin/admin-ui-entrypoint:ro",
                "-v", f"{UI / 'nginx.https.conf.template'}:/etc/nginx/nginx.https.conf.template:ro",
                "-v", f"{UI / 'nginx.https.security-headers.inc'}:/etc/nginx/nginx.https.security-headers.inc:ro",
                "-v", f"{UI / 'nginx.https.security-csp-default.inc'}:/etc/nginx/nginx.https.security-csp-default.inc:ro",
                image, check=False,
            )
            assert r.returncode == 0, r.stderr

            def logs() -> str:
                out = h.run("docker", "logs", name, check=False)
                return (out.stdout + out.stderr)[-3000:]

            assert h.wait_served(ip, 8443, h.der_of(a[0]), 60) is not None, f"nginx never served the first pair:\n{logs()}"
            pid, started = h.container_state(name)

            # 1. Both files replaced at once, old timestamps kept: only the contents differ.
            _replace_pair(certs, *b, keep_times_of=certs)
            took = h.wait_served(ip, 8443, h.der_of(b[0]), 15)
            assert took is not None, f"a pair replaced within one second was never loaded:\n{logs()}"

            # 2. The certificate arrives before its key: nginx must keep serving the old pair.
            _replace_pair(certs, c[0], None)
            deadline = time.monotonic() + 7
            while time.monotonic() < deadline:
                got = h.served_der(ip, 8443)
                assert got == h.der_of(b[0]), "a certificate without its key changed what is served (or broke TLS)"
                time.sleep(0.5)

            # 3. The key arrives: the new pair is served.
            _replace_pair(certs, None, c[1])
            took3 = h.wait_served(ip, 8443, h.der_of(c[0]), 15)
            assert took3 is not None, f"the completed pair was never loaded:\n{logs()}"
            assert h.container_state(name) == (pid, started), "the Admin UI container was restarted"
            print(f"Admin UI reload ({image}): same-second pair after {took:.1f} s, "
                  f"completed pair after {took3:.1f} s; nginx pid {pid} unchanged")
        finally:
            h.remove(containers=(name,), network=net)
