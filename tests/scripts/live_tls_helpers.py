"""Shared pieces of the live certificate-reload tests (W2-K2).

Throwaway certificates made with the host's openssl, a private Docker network in
10.213.0.0/16, and a TLS client that returns the certificate a server presents. Nothing here
touches the product stack; every container and network is removed by the caller.
"""

from __future__ import annotations

import os
import random
import ssl
import subprocess
import time
from pathlib import Path

REQUIRE = os.environ.get("AMASTAN_REQUIRE_LIVE") == "1"


def run(*args: str, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), capture_output=True, text=True, timeout=timeout, check=check)


def make_ca(directory: Path, name: str = "ca") -> tuple[Path, Path]:
    key, crt = directory / f"{name}.key", directory / f"{name}.crt"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
        "-subj", f"/CN=live test {name}", "-keyout", str(key), "-out", str(crt))
    return crt, key


def make_leaf(directory: Path, name: str, ca_crt: Path, ca_key: Path, ip: str) -> tuple[Path, Path]:
    """A leaf signed by the test CA, with its own key and serial. Returns (crt, key)."""
    key, csr, crt = directory / f"{name}.key", directory / f"{name}.csr", directory / f"{name}.crt"
    ext = directory / f"{name}.ext"
    ext.write_text(f"subjectAltName=IP:{ip}\n", encoding="utf-8")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
        "-keyout", str(key), "-out", str(csr))
    run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-set_serial", str(random.randrange(1 << 62)), "-days", "20", "-extfile", str(ext),
        "-out", str(crt))
    csr.unlink()
    ext.unlink()
    return crt, key


def der_of(pem_file: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(pem_file.read_text(encoding="utf-8"))


def served_der(ip: str, port: int, timeout: float = 2.0) -> bytes | None:
    """The certificate the server presents, or None when the handshake fails."""
    try:
        return ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate((ip, port), timeout=timeout))
    except (OSError, ssl.SSLError, ValueError):
        return None


def wait_served(ip: str, port: int, want: bytes, seconds: float) -> float | None:
    """Seconds until the server presents `want`, or None if it never does within `seconds`."""
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        if served_der(ip, port) == want:
            return time.monotonic() - start
        time.sleep(0.2)
    return None


def create_network(tag: str) -> tuple[str, str]:
    """A private bridge network in 10.213.0.0/16. Returns (name, 'a.b.c' prefix)."""
    last = ""
    for _ in range(20):
        third = random.randrange(100, 250)
        r = run("docker", "network", "create", "--driver", "bridge", "--subnet", f"10.213.{third}.0/24",
                tag, check=False)
        if r.returncode == 0:
            return tag, f"10.213.{third}"
        last = r.stderr.strip()
    raise RuntimeError(f"no free private subnet in 10.213.0.0/16: {last}")


def container_state(name: str) -> tuple[int, str]:
    out = run("docker", "inspect", "-f", "{{.State.Pid}} {{.State.StartedAt}}", name).stdout.split()
    return int(out[0]), out[1]


def remove(*, containers: tuple[str, ...] = (), network: str | None = None) -> None:
    for c in containers:
        run("docker", "rm", "-f", c, check=False)
    if network:
        run("docker", "network", "rm", network, check=False)


def image_present(image: str) -> bool:
    return run("docker", "image", "inspect", image, check=False).returncode == 0
