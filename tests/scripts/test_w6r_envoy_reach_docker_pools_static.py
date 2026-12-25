"""W6R-ENVOY round 4, finding P2 W6R-ENVOY-REACH (static checks, no Docker).

On a release image the customer has no way to set AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS, swg-network has no fixed
subnet, and Docker's default address pools end in a 192.168.0.0/16 fallback, which the proxy guard does not deny:
once Docker's 172 pools are used up, swg-network lands outside the deny list and Envoy refuses to start. So:

- the image sets Docker's `default-address-pools` entirely inside 172.16.0.0/12: Docker's usual first choices
  first (172.17.0.0/16), no 192.168.0.0/16, at least as many networks as Docker's default 172 pools, disjoint from
  each other and from every fixed subnet in the compose files;
- round 5: one function (lib-provision.sh `amastan_docker_pin_address_pools`) merges them into daemon.json on BOTH
  paths of 00-install-docker.sh: a fresh install, and Docker already present (a re-run, or a base image that has
  Docker), where it touches the pools only, restarts Docker only if the file changed, and fails on a file that is
  not a JSON object. These tests run the script's already-present path and its fresh-install section under stubs
  (systemctl, docker), and the function itself, on a temporary daemon.json;
- 00b-install-runsc.sh merges daemon.json afterwards and must keep them (its merge code is run on each result);
- packaging/image/docs/docker-image-bundles.md shows the same daemon.json;
- every network an Envoy service (envoy, envoy-a, envoy-b) joins has no fixed subnet (it comes from the pools) or
  one inside the guard's deny list (sidecar/app/proxy_dest_guard.py DENIED_PREFIXES).
"""

from __future__ import annotations

import ast
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALL_DOCKER = ROOT / "packaging/image/scripts/00-install-docker.sh"
INSTALL_RUNSC = ROOT / "packaging/image/scripts/00b-install-runsc.sh"
BUNDLES_DOC = ROOT / "packaging/image/docs/docker-image-bundles.md"
GUARD = ROOT / "sidecar/app/proxy_dest_guard.py"
DOCKER_BRIDGES = ipaddress.IPv4Network("172.16.0.0/12")
# Docker's built-in local-scope pools (libnetwork ipamutils), 172 part: 15 networks of /16, 172.17 first. The
# built-in list ends with 192.168.0.0/16 split in /20s: the fallback the image must not keep.
DOCKER_DEFAULT_172_POOLS = (("172.17.0.0/16", 16), ("172.18.0.0/16", 16), ("172.19.0.0/16", 16),
                            ("172.20.0.0/14", 16), ("172.24.0.0/14", 16), ("172.28.0.0/14", 16))
ENVOY_SERVICES = ("envoy", "envoy-a", "envoy-b")


def _compose_files() -> list[Path]:
    """Every compose file a layout can use (as test_w6r_envoy_accept_attached_compose_static.py), plus archives."""
    files = {*ROOT.glob("docker-compose*.yml"), *ROOT.glob("compose/**/*.yml"),
             *ROOT.glob("third_party/goblin/deploy/**/*.yml"), *ROOT.glob("archive/**/*.yml")}
    return sorted(files)


def _fixed_subnets() -> dict[str, list[ipaddress.IPv4Network]]:
    """`subnet:` values in compose files, defaults of `${VAR:-x}` included."""
    out: dict[str, list[ipaddress.IPv4Network]] = {}
    for path in _compose_files():
        for m in re.finditer(r"(?m)^\s*-?\s*subnet:\s*[\"']?(?:\$\{[A-Z0-9_]+:-)?([0-9.]+/[0-9]+)",
                             path.read_text(encoding="utf-8", errors="replace")):
            out.setdefault(path.relative_to(ROOT).as_posix(), []).append(ipaddress.IPv4Network(m.group(1)))
    return out


LIB = ROOT / "packaging/image/scripts/lib-provision.sh"
# W9-SEC1: AMASTAN_DOCKER_DAEMON_JSON is test-gated in lib-provision.sh: honoured only under the marker.
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"
POOLS_KEY = "default-address-pools"


class _Box:
    """A temporary /etc/docker and a bin dir with stub systemctl and docker that log their calls."""

    def __init__(self, tc: unittest.TestCase):
        self._dir = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        tc.addCleanup(self._dir.cleanup)
        root = Path(self._dir.name)
        self.etc = root / "etc" / "docker"
        self.daemon_json = self.etc / "daemon.json"
        self.log = root / "calls"
        self.bin = root / "bin"
        self.bin.mkdir()
        for name in ("systemctl", "docker"):
            stub = self.bin / name
            stub.write_text(f'#!/bin/sh\necho "{name} $*" >>"$STUB_LOG"\nexit 0\n', encoding="utf-8")
            stub.chmod(0o755)

    def env(self) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith("AMASTAN_")}
        env.update({"PATH": f"{self.bin}:/usr/bin:/bin", "STUB_LOG": str(self.log),
                    "AMASTAN_DOCKER_DAEMON_JSON": str(self.daemon_json)})
        return env

    def bash(self, script: str) -> subprocess.CompletedProcess:
        return subprocess.run([str(WITH_MARKER), "bash", "-c", script], env=self.env(), text=True, capture_output=True, timeout=60,
                              check=False)

    def calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def restarts(self) -> int:
        return self.calls().count("systemctl restart docker.service")

    def read(self) -> dict:
        return json.loads(self.daemon_json.read_text(encoding="utf-8"))


def _pin(box: _Box, *args: str) -> subprocess.CompletedProcess:
    """lib-provision.sh's function, as the image scripts call it."""
    return box.bash(f'set -euo pipefail; source "{LIB}"; AMASTAN_PROVISION_SCRIPT=test; '
                    f'amastan_docker_pin_address_pools {" ".join(args)}')


def _fresh_install_section() -> str:
    """00-install-docker.sh from `install -d -m 0755 /etc/docker` to its Docker restart (the fresh-install path)."""
    m = re.search(r"(?ms)^install -d -m 0755 /etc/docker\n.*?"
                  r"^systemctl restart docker\.service 2>/dev/null \|\| amastan_ensure_docker_running\n",
                  INSTALL_DOCKER.read_text(encoding="utf-8"))
    assert m, "00-install-docker.sh: fresh-install daemon.json section not found"
    return m.group(0)


def _run_fresh_install(box: _Box) -> subprocess.CompletedProcess:
    section = _fresh_install_section().replace("/etc/docker", str(box.etc))
    return box.bash(f'set -euo pipefail; source "{LIB}"; AMASTAN_PROVISION_SCRIPT=00-install-docker.sh\n{section}')


def _run_already_present(box: _Box) -> subprocess.CompletedProcess:
    """The real 00-install-docker.sh with `docker` on PATH (a re-run, or a base image with Docker)."""
    # The lib from the tree; its serial-console note (/dev/ttyS0) is silenced so a test never writes there.
    script = INSTALL_DOCKER.read_text(encoding="utf-8").replace(
        "source /var/lib/amastan-build/lib-provision.sh", f'source "{LIB}"; amastan_provision_tty() {{ :; }}')
    copy = box.bin.parent / "00-install-docker.sh"
    copy.write_text(script, encoding="utf-8")
    return subprocess.run([str(WITH_MARKER), "bash", str(copy)], env=box.env(), text=True, capture_output=True, timeout=60,
                          check=False)


def _runsc_merge(box: _Box) -> dict:
    m = re.search(r"(?ms)^python3 - \"\$DAEMON_JSON\" \"\$INSTALL_PATH\" <<'PY'\n(.*?)^PY$",
                  INSTALL_RUNSC.read_text(encoding="utf-8"))
    assert m, "00b-install-runsc.sh no longer merges daemon.json with its python heredoc"
    for _ in range(2):   # the image build may run it again
        r = subprocess.run([sys.executable, "-I", "-", str(box.daemon_json), "/usr/local/bin/runsc"],
                           input=m.group(1), text=True, capture_output=True, timeout=30, check=False)
        assert r.returncode == 0, r.stderr
    return box.read()


def _daemon_json_written_by_the_image() -> dict:
    """What a fresh image build writes (the fresh-install path, run under stubs)."""
    tc = unittest.TestCase()
    box = _Box(tc)
    try:
        r = _run_fresh_install(box)
        assert r.returncode == 0, r.stdout + r.stderr
        return box.read()
    finally:
        tc.doCleanups()


def _pools_json() -> list[dict]:
    return _daemon_json_written_by_the_image()[POOLS_KEY]


def _pools(data: dict) -> list[tuple[ipaddress.IPv4Network, int]]:
    pools = data.get("default-address-pools")
    assert isinstance(pools, list) and pools, "daemon.json has no default-address-pools"
    out = []
    for p in pools:
        assert set(p) == {"base", "size"}, p
        out.append((ipaddress.IPv4Network(p["base"]), int(p["size"])))
    return out


def _deny_prefixes() -> list[ipaddress.IPv4Network]:
    tree = ast.parse(GUARD.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "DENIED_PREFIXES" for t in node.targets):
            return [ipaddress.IPv4Network(f"{ip}/{plen}") for ip, plen in ast.literal_eval(node.value)]
    raise AssertionError("DENIED_PREFIXES not found in proxy_dest_guard.py")


def _block(text: str, indent: int, name: str) -> str | None:
    """The lines under `name:` at `indent` spaces, up to the next key at that indent or less."""
    m = re.search(rf"(?m)^ {{{indent}}}{re.escape(name)}:[^\n]*\n((?:(?: {{{indent + 1},}}|\s*#|\s*$)[^\n]*\n)*)", text)
    return m.group(1) if m else None


def _top_level(text: str, key: str) -> str | None:
    m = re.search(rf"(?m)^{key}:[^\n]*\n((?:(?:[ \t]+|\s*#|\s*$)[^\n]*\n)*)", text)
    return m.group(1) if m else None


def _envoy_networks() -> dict[str, set[str]]:
    """Network names each Envoy service joins, per compose file (list form and map form)."""
    out: dict[str, set[str]] = {}
    for path in _compose_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        services = _top_level(text, "services")
        if services is None:
            continue
        for svc in ENVOY_SERVICES:
            blk = _block(services, 2, svc)
            nets = _block(blk, 4, "networks") if blk else None
            if not nets:
                continue
            names = set(re.findall(r"(?m)^ {6}-\s*([A-Za-z0-9_.-]+)\s*$", nets))
            names |= set(re.findall(r"(?m)^ {6}([A-Za-z0-9_.-]+):", nets))
            out.setdefault(svc, set()).update(names)
    return out


def _network_subnets(name: str) -> list[ipaddress.IPv4Network]:
    subnets = []
    for path in _compose_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        nets = _top_level(text, "networks")
        blk = _block(nets, 2, name) if nets else None
        if blk:
            subnets += [ipaddress.IPv4Network(s) for s in
                        re.findall(r"(?m)subnet:\s*[\"']?(?:\$\{[A-Z0-9_]+:-)?([0-9.]+/[0-9]+)", blk)]
    return subnets


class ImageDockerPoolsTests(unittest.TestCase):
    def test_the_image_sets_pools_inside_the_docker_bridge_range(self):
        pools = _pools(_daemon_json_written_by_the_image())
        self.assertEqual(pools[0], (ipaddress.IPv4Network("172.17.0.0/16"), 16), "Docker's usual first choice first")
        for base, size in pools:
            with self.subTest(pool=str(base)):
                self.assertTrue(base.subnet_of(DOCKER_BRIDGES), f"{base} is outside 172.16.0.0/12")
                self.assertGreaterEqual(size, base.prefixlen)
                self.assertLessEqual(size, 24, "each network keeps room for the stack's containers")
                self.assertFalse(base.overlaps(ipaddress.IPv4Network("192.168.0.0/16")))
        for i, (a, _) in enumerate(pools):
            for b, _ in pools[i + 1:]:
                self.assertFalse(a.overlaps(b), f"{a} overlaps {b}")

    def test_the_pools_keep_dockers_usual_order_and_give_at_least_as_many_networks(self):
        pools = _pools(_daemon_json_written_by_the_image())
        default_count = sum(2 ** (size - ipaddress.IPv4Network(b).prefixlen) for b, size in DOCKER_DEFAULT_172_POOLS)
        self.assertEqual(default_count, 15)
        count = sum(2 ** (size - base.prefixlen) for base, size in pools)
        self.assertGreaterEqual(count, default_count)
        # The networks Docker hands out first stay the ones it hands out today (172.17.0.0/16, 172.18.0.0/16, ...).
        first = [str(n) for base, size in pools for n in base.subnets(new_prefix=size)][:13]
        self.assertEqual(first, [f"172.{i}.0.0/16" for i in range(17, 30)])

    def test_the_pools_never_overlap_a_fixed_compose_subnet(self):
        fixed = _fixed_subnets()
        found = {str(n) for nets in fixed.values() for n in nets}
        # The extraction is honest: the subnets this finding names are all seen.
        for want in ("172.31.1.0/28", "172.31.2.0/29", "172.31.3.0/29", "10.213.80.0/24", "172.30.0.0/24"):
            self.assertIn(want, found)
        for base, _ in _pools(_daemon_json_written_by_the_image()):
            for rel, nets in fixed.items():
                for n in nets:
                    with self.subTest(pool=str(base), fixed=f"{rel}: {n}"):
                        self.assertFalse(base.overlaps(n), f"pool {base} overlaps {n} ({rel})")

    def test_the_fresh_install_path_sets_the_pools_and_restarts_docker_once(self):
        box = _Box(self)
        r = _run_fresh_install(box)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = box.read()
        self.assertEqual(data["features"], {"containerd-snapshotter": True})
        self.assertEqual(data[POOLS_KEY], _pools_json())
        self.assertEqual(box.restarts(), 1, box.calls())
        merged = _runsc_merge(box)
        self.assertEqual(merged[POOLS_KEY], data[POOLS_KEY])
        self.assertEqual(merged["features"], data["features"])
        self.assertEqual(merged["runtimes"], {"runsc": {"path": "/usr/local/bin/runsc"}})

    def test_the_already_present_path_pins_only_the_pools(self):
        """Docker already there (P2 round 5: the script used to exit before writing anything)."""
        cases = {
            "no daemon.json": None,
            "other settings": {"log-driver": "journald", "features": {"containerd-snapshotter": False},
                               "registry-mirrors": ["https://mirror.example"]},
            "other pools": {"default-address-pools": [{"base": "10.200.0.0/16", "size": 24}], "debug": True},
        }
        for label, before in cases.items():
            with self.subTest(case=label):
                box = _Box(self)
                if before is not None:
                    box.etc.mkdir(parents=True)
                    box.daemon_json.write_text(json.dumps(before), encoding="utf-8")
                r = _run_already_present(box)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("docker already present", r.stdout)
                data = box.read()
                expected = {k: v for k, v in (before or {}).items() if k != POOLS_KEY}
                expected[POOLS_KEY] = _pools_json()
                self.assertEqual(data, expected, "only the pools change; nothing else is added or changed")
                self.assertEqual(box.restarts(), 1, box.calls())
                # Run again: already pinned, the file stays byte for byte and Docker is not restarted.
                text = box.daemon_json.read_text(encoding="utf-8")
                r = _run_already_present(box)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(box.daemon_json.read_text(encoding="utf-8"), text)
                self.assertEqual(box.restarts(), 1, box.calls())
                merged = _runsc_merge(box)
                self.assertEqual(merged[POOLS_KEY], _pools_json())
                self.assertEqual({k: v for k, v in merged.items() if k != "runtimes"},
                                 {**expected, **({"features": {"containerd-snapshotter": True}}
                                                 if "features" not in expected else {})})

    def test_the_pin_function_restarts_only_on_change_and_refuses_a_non_object(self):
        box = _Box(self)
        r = _pin(box, "--no-restart")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(box.read(), {POOLS_KEY: _pools_json()})
        self.assertEqual(box.restarts(), 0, "--no-restart: the caller restarts Docker")
        r = _pin(box)
        self.assertEqual((r.returncode, box.restarts()), (0, 0), "unchanged: no restart")
        # An empty file is an empty object (as 00b-install-runsc.sh reads it).
        box.daemon_json.write_text("", encoding="utf-8")
        r = _pin(box)
        self.assertEqual((r.returncode, box.restarts()), (0, 1), r.stdout + r.stderr)
        self.assertEqual(box.read(), {POOLS_KEY: _pools_json()})
        for bad in ("[]", '"x"', "42", "{not json", '{"a": 1}{'):
            with self.subTest(daemon_json=bad):
                box.daemon_json.write_text(bad, encoding="utf-8")
                calls = len(box.calls())
                r = _pin(box)
                self.assertNotEqual(r.returncode, 0, f"{bad!r} accepted")
                self.assertIn(str(box.daemon_json), r.stderr)
                self.assertEqual(box.daemon_json.read_text(encoding="utf-8"), bad, "a refused file is not changed")
                self.assertEqual(len(box.calls()), calls, "nothing restarted")
                r = _run_already_present(box)
                self.assertNotEqual(r.returncode, 0, "the provisioner fails loud")

    def test_the_pin_function_keeps_the_file_mode_on_a_rewrite(self):
        """W6F-P4: the rewrite goes through a temporary file and a rename, so the mode is the one the function
        sets, not the umask's: an existing daemon.json keeps its mode, a new one is 0644, whatever the umask. No
        temporary file is left beside it."""
        for umask, mode in ((0o022, 0o600), (0o022, 0o640), (0o077, 0o644), (0o002, 0o604)):
            with self.subTest(umask=oct(umask), mode=oct(mode)):
                box = _Box(self)
                box.etc.mkdir(parents=True)
                box.daemon_json.write_text(json.dumps({"log-driver": "journald", POOLS_KEY: []}), encoding="utf-8")
                box.daemon_json.chmod(mode)
                r = box.bash(f'umask {umask:03o}; set -euo pipefail; source "{LIB}"; AMASTAN_PROVISION_SCRIPT=test; '
                             "amastan_docker_pin_address_pools --no-restart")
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("default-address-pools set in", r.stdout, "the file was rewritten")
                self.assertEqual(box.read(), {"log-driver": "journald", POOLS_KEY: _pools_json()})
                self.assertEqual(oct(stat.S_IMODE(box.daemon_json.stat().st_mode)), oct(mode))
                self.assertEqual(sorted(p.name for p in box.etc.iterdir()), ["daemon.json"])
        for umask in (0o022, 0o077):
            with self.subTest(umask=oct(umask), mode="new file"):
                box = _Box(self)
                r = box.bash(f'umask {umask:03o}; set -euo pipefail; source "{LIB}"; AMASTAN_PROVISION_SCRIPT=test; '
                             "amastan_docker_pin_address_pools --no-restart")
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(oct(stat.S_IMODE(box.daemon_json.stat().st_mode)), oct(0o644))
                self.assertEqual(sorted(p.name for p in box.etc.iterdir()), ["daemon.json"])

    def test_both_paths_of_the_script_call_the_one_function(self):
        text = INSTALL_DOCKER.read_text(encoding="utf-8")
        present = re.search(r"(?ms)^if command -v docker >/dev/null 2>&1; then\n(.*?)^fi$", text)
        self.assertIsNotNone(present)
        self.assertRegex(present.group(1), r"(?m)^\s*amastan_docker_pin_address_pools\s*$")
        self.assertRegex(_fresh_install_section(), r"(?m)^amastan_docker_pin_address_pools --no-restart$")
        self.assertEqual(len(re.findall(r'"default-address-pools"', text)), 0, "the pools are defined once, in the lib")

    def test_the_bundle_doc_shows_the_same_daemon_json(self):
        doc = BUNDLES_DOC.read_text(encoding="utf-8")
        m = re.search(r"(?s)Set `/etc/docker/daemon\.json`:\s*```json\n(.*?)```", doc)
        self.assertIsNotNone(m, "docker-image-bundles.md no longer shows the daemon.json it sets")
        self.assertEqual(json.loads(m.group(1)), _daemon_json_written_by_the_image())
        self.assertIn("172.16.0.0/12", doc)
        self.assertIn("192.168.0.0/16", doc)


class EnvoyNetworksAreGuardedTests(unittest.TestCase):
    def test_every_network_an_envoy_joins_is_unpinned_or_inside_the_deny_list(self):
        deny = _deny_prefixes()
        self.assertIn(DOCKER_BRIDGES, deny)
        joined = _envoy_networks()
        # The extraction is honest: the networks Envoy is known to join are seen.
        self.assertIn("swg-network", joined.get("envoy-a", set()))
        self.assertIn("tls-bump", joined.get("envoy-a", set()))
        self.assertIn("swg-network", joined.get("envoy", set()))
        for svc, names in sorted(joined.items()):
            for name in sorted(names):
                for subnet in _network_subnets(name):
                    with self.subTest(service=svc, network=name, subnet=str(subnet)):
                        self.assertTrue(any(subnet.subnet_of(p) for p in deny),
                                        f"{svc} joins {name} on {subnet}, which the proxy guard does not deny")
        self.assertEqual(_network_subnets("swg-network"), [], "swg-network takes its subnet from the pools")
        # The one fixed subnet outside the deny list is never an Envoy network (F-143 Keycloak network).
        self.assertEqual(_network_subnets("keycloak-internal"), [ipaddress.IPv4Network("10.213.80.0/24")])
        self.assertFalse(any("keycloak-internal" in names for names in joined.values()))


if __name__ == "__main__":
    unittest.main()
