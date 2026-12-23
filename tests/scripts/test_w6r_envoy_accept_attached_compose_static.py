"""W6R-ENVOY (item 6): the operator setting AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS reaches every Envoy of every
layout from the stack .env, empty by default, and .env.example documents it (static checks, no Docker).

Every layout's Envoy is defined in docker-compose.yml: `envoy` (single profile), `envoy-a` and `envoy-b`
(appliance; Standard, Lite and Community run `envoy-a` only, `envoy-b` is ha-only there). The overlays
(docker-compose.lab-appliance.yml, compose/layout/*.yml, compose/community/*.yml, compose/modules/*.yml, ...)
merge `environment` by key unless they replace it (`!override` / `!reset`). So the setting is set once per
Envoy service in docker-compose.yml, and no other compose file may replace an Envoy environment or set the key.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "docker-compose.yml"
KEY = "AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS"
ENTRY = f"{KEY}=${{{KEY}:-}}"
ENVOY_SERVICES = ("envoy", "envoy-a", "envoy-b")


def _service_block(text: str, name: str) -> str | None:
    """The indented block of `name:` under top-level services, or None."""
    m = re.search(rf"(?m)^  {re.escape(name)}:[ \t]*\n((?:    .*\n|[ \t]*\n)*)", text)
    return m.group(0) if m else None


def _environment(block: str) -> list[str]:
    m = re.search(r"(?m)^    environment:[ \t]*\n((?:      .*\n)+)", block)
    assert m, "no environment list"
    return [ln.strip()[2:].strip() for ln in m.group(1).splitlines() if ln.strip().startswith("- ")]


def _compose_files() -> list[Path]:
    files = {*ROOT.glob("docker-compose*.yml"), *ROOT.glob("compose/**/*.yml"),
             *ROOT.glob("third_party/goblin/deploy/**/*.yml")}
    return sorted(files)


# W6R round 4 (finding W6R-ENVOY-REACH): the one sentence about support customer text may carry (as in
# test_envoy_config_rendering.py).
SUPPORT_WINDOW = "open a support window on the appliance console (Support) so Amastan support can set it"


def assert_no_support_only_path(tc: unittest.TestCase, text: str, allow_window: bool = False) -> None:
    """W6R rounds 3-4: customer text never gives `stack-restart` (the SSH gate refuses it), the break-glass
    `restart-stack` or another mention of support (their menu is not the customer's); with allow_window, exactly
    the support-window sentence is allowed, once."""
    for never in ("stack-restart", "restart-stack", "as user amastan", "as user `amastan`"):
        tc.assertNotIn(never, text)
    if allow_window:
        text = text.replace(SUPPORT_WINDOW, "", 1)
    tc.assertNotRegex(text, r"(?i)\bsupport\b")


def _flat(text: str) -> str:
    """Comment or table text as one line: comment marks dropped, line breaks and runs of blanks made one space."""
    return " ".join(ln.lstrip().lstrip("#").strip() for ln in text.splitlines()).replace("  ", " ")


def _own_comment(text: str, setting: str) -> str:
    """The comment lines right above `# <setting>=`, up to the previous commented setting."""
    lines = text[:text.index(f"# {setting}=")].splitlines()
    out: list[str] = []
    for ln in reversed(lines):
        if not ln.startswith("#") or re.match(r"^#\s*[A-Z][A-Z0-9_]*=", ln):
            break
        out.insert(0, ln)
    return "\n".join(out)


class EnvoyAcceptSettingComposeTests(unittest.TestCase):
    def test_every_envoy_service_passes_the_setting_from_the_stack_env(self):
        text = BASE.read_text(encoding="utf-8")
        for name in ENVOY_SERVICES:
            with self.subTest(service=name):
                block = _service_block(text, name)
                self.assertIsNotNone(block, name)
                env = _environment(block)
                self.assertIn(ENTRY, env)
                keys = [e.split("=", 1)[0] for e in env]
                self.assertEqual(keys.count(KEY), 1, env)
                # Envoy runs the entrypoint that reads it.
                self.assertIn("amastan-envoy-entrypoint.sh", block)

    def test_no_overlay_replaces_an_envoy_environment_or_sets_the_key(self):
        files = _compose_files()
        self.assertIn(BASE, files)
        self.assertIn(ROOT / "compose/layout/standard.yml", files)
        self.assertIn(ROOT / "compose/community/appliance-services.yml", files)
        for path in files:
            text = path.read_text(encoding="utf-8")
            rel = path.relative_to(ROOT)
            for name in ENVOY_SERVICES:
                block = _service_block(text, name)
                if block is None:
                    continue
                with self.subTest(file=str(rel), service=name):
                    self.assertNotRegex(block, r"(?m)^    environment:\s*!(override|reset)", "would drop the setting")
            # Set as a list item (`- KEY=...`) or a map entry (`KEY: ...`); comments and ${KEY} do not count.
            hits = len(re.findall(rf"(?m)^[ \t]*(?:-[ \t]*)?{KEY}[ \t]*[=:]", text))
            self.assertEqual(hits, len(ENVOY_SERVICES) if path == BASE else 0, rel)

    def test_env_example_documents_it_empty_by_default(self):
        text = (ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn(f"# {KEY}=\n", text)
        # Never set to a value in the example (first-boot copies it to .env).
        self.assertNotRegex(text, rf"(?m)^\s*{KEY}\s*=")
        self.assertNotRegex(text, rf"(?m)^#\s*{KEY}=\S")
        # Its own comment tells the operator what it does and the better fix.
        block = _flat(_own_comment(text, KEY))
        for want in ("172.16.0.0/12", "egress", "exact"):
            self.assertIn(want, block)
        # W6R round 4 (customer text): a release image cannot set it, so a support window lets Amastan support set
        # it; new images keep Docker's networks inside 172.16.0.0/12; a lab or dev checkout sets it here or with
        # the SSH gate's runtime-set. Never stack-restart, restart-stack, SSH as amastan, or other support text.
        for want in ("release image", SUPPORT_WINDOW, "new images keep Docker's networks inside 172.16.0.0/12",
                     "lab or dev checkout", f"`runtime-set {KEY}="):
            self.assertIn(want, block)
        self.assertLess(block.index(SUPPORT_WINDOW), block.index("lab or dev checkout"), block)
        assert_no_support_only_path(self, block, allow_window=True)

    # PUBLIC CI COPY ONLY (fckalbo/swg-ci): docs/ is deliberately not published, so the runbook, hardening and
    # break-glass docs this test reads are absent here. The private tree runs it unchanged (CTO run, ledger).
    @unittest.skip("[public copy: docs/ not published] operator docs name the appliance path")
    def test_operator_docs_name_the_appliance_path(self):
        """W6R round 4: the support runbook and the hardening row give the release-image path (a support window,
        then Amastan support's `envoy-accept-subnets`), the image's Docker pools, and the lab or dev path (the
        stack .env or the SSH gate's runtime-set). Never stack-restart, never SSH as amastan. The runbook is for
        Amastan support, so it may name their menu; the hardening row carries only the support-window sentence."""
        for rel in ("docs/ops/support-runbook-firewall-and-boot.md", "docs/security/hardening-r1.1.md"):
            with self.subTest(doc=rel):
                rows = [ln for ln in _read(rel).splitlines() if KEY in ln]
                self.assertTrue(rows, rel)
                text = _flat("\n".join(rows))
                for want in (SUPPORT_WINDOW, "`envoy-accept-subnets", f"`runtime-set {KEY}=", "lab or dev checkout",
                             "172.16.0.0/12"):
                    self.assertIn(want, text)
                for never in ("stack-restart", "as user `amastan`", "as user amastan"):
                    self.assertNotIn(never, text)
        hardening = _read("docs/security/hardening-r1.1.md")
        assert_no_support_only_path(self, _flat("\n".join(ln for ln in hardening.splitlines() if KEY in ln)),
                                    allow_window=True)
        self.assertIn("default-address-pools", hardening)
        # The runbook says what was not run on a built image.
        runbook = _read("docs/ops/support-runbook-firewall-and-boot.md")
        not_verified = runbook[runbook.index("## Not verified in this runbook"):]
        for want in ("envoy-accept-subnets", "default-address-pools"):
            self.assertIn(want, not_verified)
        # The support menu's own table lists the action.
        self.assertRegex(_read("docs/ops/breakglass.md"), r"(?m)^\| `envoy-accept-subnets <subnets>`")

    def test_compose_comments_never_give_a_support_only_path(self):
        comments = re.findall(rf"(?ms)^[ \t]*# W6R:.*?^[ \t]*- {KEY}=", _read(BASE.relative_to(ROOT).as_posix()))
        self.assertEqual(len(comments), 3)
        for c in comments:
            assert_no_support_only_path(self, c)



def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _go_func(text: str, name: str) -> str:
    m = re.search(rf"(?ms)^func {re.escape(name)}\(.*?^}}\n", text)
    assert m, f"func {name} not found"
    return m.group(0)


class RuntimeSetReachesEnvoyTests(unittest.TestCase):
    """W6R rounds 2-3: on a built appliance the operator sets the key with `amastan-priv runtime-set KEY=VALUE`
    (over the SSH gate the verb is the first word: `runtime-set KEY=VALUE`), then restarts the appliance;
    amastan-stack.service starts at boot. (Amastan support's break-glass `restart-stack` restarts the same unit.)
    `amastan-priv stack-restart` is not on the SSH gate. Each hop, statically:

    1. runtime-set allows the key (priv.runtimeKeys; its values: priv/w6r_envoy_accept_subnets_test.go) and
       writes it to /etc/amastan/runtime.env (cmd/amastan-priv/live.go writeRuntimeKey); the SSH gate allows it;
    2. the stack unit starts at boot, and the break-glass `restart-stack` restarts it;
    3. amastan-stack.service has runtime.env as its EnvironmentFile and runs amastan-stack-up (installed by the
       image); no drop-in replaces or unsets that environment;
    4. amastan-stack-up runs `docker compose ... up -d` from SWG_COMPOSE_CMD in that environment (no env -i; the
       key is never set or unset there), and the built appliance's compose argv starts with docker-compose.yml;
    5. docker-compose.yml interpolates ${KEY:-} into envoy, envoy-a and envoy-b (EnvoyAcceptSettingComposeTests).

    That the process environment wins over the project .env when compose interpolates is Docker Compose's
    documented order; it is compose's behaviour, not re-proved here (a `docker compose config` render would).
    """

    def test_runtime_set_allows_the_key_and_writes_it_to_runtime_env(self):
        verbs = _read("appliance-cli/internal/priv/verbs.go")
        keys = re.search(r"(?ms)^var runtimeKeys = map\[string\]struct\{\}\{\n(.*?)^\}\n", verbs)
        self.assertIsNotNone(keys)
        self.assertIn(f'"{KEY}"', keys.group(1))
        self.assertRegex(_read("appliance-cli/internal/priv/runtime_values.go"), rf'(?m)^\s*case "{KEY}":')
        live = _read("appliance-cli/cmd/amastan-priv/live.go")
        self.assertRegex(_go_func(live, "liveRuntimeSet"),
                         r'k, v, _ := strings\.Cut\(kv, "="\)\n\s*undo, changed, err := writeRuntimeKey\(k, v\)\n')
        write = _go_func(live, "writeRuntimeKey")
        self.assertIn('logical := "/etc/amastan/runtime.env"', write)
        self.assertIn("path := priv.RuntimeEnvPath()", write)
        self.assertIn("os.WriteFile(path,", write)
        self.assertIn('filepath.Join(LiveRoot(), "etc/amastan/runtime.env")',
                      _go_func(_read("appliance-cli/internal/priv/livepaths.go"), "RuntimeEnvPath"))

    def test_runtime_set_is_on_the_ssh_gate_and_stack_restart_is_not(self):
        gate = _read("packaging/host/bin/amastan-ssh-gate")
        verbs = re.search(r"(?ms)^readonly -a AMASTAN_PRIV_VERBS=\(\n(.*?)^\)\n", gate)
        self.assertIsNotNone(verbs)
        self.assertIn("runtime-set", verbs.group(1).split())
        self.assertNotIn("stack-restart", verbs.group(1).split())
        # The verb is the first word; the gate runs amastan-priv itself.
        self.assertIn('verb=${words[0]}', gate)
        self.assertIn('exec "$SUDO" -n "$AMASTAN_PRIV" "$verb" "${args[@]}"', gate)

    def test_a_restart_of_the_appliance_starts_the_stack_unit(self):
        self.assertRegex(_read("packaging/image/files/amastan-stack.service"), r"(?m)^WantedBy=multi-user\.target$")
        self.assertRegex(_read("packaging/image/scripts/01-install-amastan-host.sh"),
                         r"(?m)^\s*systemctl enable amastan-stack\.service$")
        self.assertIn('{Name: "restart-stack", Changes: true, Timeout: 20 * time.Minute, '
                      'Help: "Restart all Amastan containers"}', _read("appliance-cli/internal/support/actions.go"))
        self.assertRegex(_read("appliance-cli/internal/support/run.go"),
                         r'case "restart-stack":\n(?:.*\n){0,3}\s*return x\(binSystemctl, "restart", '
                         r'"amastan-stack\.service"\)\n')

    def test_the_stack_unit_gives_runtime_env_to_amastan_stack_up(self):
        unit = _read("packaging/image/files/amastan-stack.service")
        self.assertRegex(unit, r"(?m)^EnvironmentFile=-/etc/amastan/runtime\.env$")
        self.assertRegex(unit, r"(?m)^ExecStart=/usr/local/sbin/amastan-stack-up$")
        self.assertNotRegex(unit, r"(?m)^(UnsetEnvironment|PassEnvironment)=")
        install = _read("packaging/image/scripts/01-install-amastan-host.sh")
        self.assertIn('install -m 0755 "$FILES_DIR/amastan-stack-up" /usr/local/sbin/amastan-stack-up', install)
        self.assertIn('install -m 0644 "$FILES_DIR/amastan-stack.service" /etc/systemd/system/', install)
        dropins = [*ROOT.glob("packaging/image/files/amastan-stack.service.d-*.conf"),
                   *ROOT.glob("packaging/host/firewall/amastan-stack.service.d-*.conf")]
        self.assertTrue(dropins)
        for path in dropins:
            with self.subTest(dropin=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"),
                                    r"(?m)^\s*(EnvironmentFile|Environment|UnsetEnvironment|ExecStart)=")

    def test_amastan_stack_up_runs_compose_in_that_environment(self):
        up = _read("packaging/image/files/amastan-stack-up")
        # Ruling W9-1 GATE-BEFORE-SOURCE: the runtime is test-gated; the fixed one is runtime.env.
        for want in (r"(?m)^_STACK_FIXED_RUNTIME=/etc/amastan/runtime\.env$",
                     r'(?m)^RUNTIME=\$\(stack_test_gated_path AMASTAN_STACK_RUNTIME "\$_STACK_FIXED_RUNTIME"\)$',
                     r'(?m)^source "\$RUNTIME"$',
                     r'(?m)^read -r -a COMPOSE <<<"\$SWG_COMPOSE_CMD"$',
                     r'(?m)^"\$\{COMPOSE\[@\]\}" up -d --no-build --pull never'):
            self.assertRegex(up, want)
        prepare = _read("scripts/appliance/stack-prepare/lib-stack-prepare.sh")
        for label, text in (("amastan-stack-up", up), ("lib-stack-prepare.sh", prepare)):
            with self.subTest(script=label):
                self.assertNotRegex(text, r"\benv -i\b")
                self.assertNotIn(KEY, text, "the stack start must neither set nor unset the operator's value")
        argv = _read("scripts/release/lib-community-compose.sh")
        self.assertIn("docker compose -p amastan-community -f docker-compose.yml ", argv)


# PUBLIC CI COPY ONLY (fckalbo/swg-ci): docs/ is deliberately not published, so the hardening doc this class
# reads is absent here. The private tree runs it unchanged (CTO run 2026-12-21).
@unittest.skip("[public copy: docs/ not published] hardening connect-time guard row cites")
class HardeningConnectTimeGuardCiteTests(unittest.TestCase):
    """W6F-P4 (W6R envoy review 2, P4): the hardening row for the connect-time guard cites the entrypoint block
    that installs and checks the nftables rules (from its W1-F comment to the end of the set check) and the
    proxy_dest_guard.py line that defines the mark. The W6R accept code moved that block; the row kept old lines."""

    def test_the_connect_time_guard_row_cites_the_nft_block_and_the_mark(self):
        rows = [ln for ln in _read("docs/security/hardening-r1.1.md").splitlines()
                if ln.startswith("| Connect-time guard:")]
        self.assertEqual(len(rows), 1, rows)
        where = rows[0].rstrip().rstrip("|").rsplit("|", 1)[1]
        m = re.fullmatch(r"\s*`scripts/runtime/envoy-entrypoint\.sh:(\d+)-(\d+)`; `proxy_dest_guard\.py:(\d+)`\s*", where)
        self.assertIsNotNone(m, where)
        first, last, mark = (int(g) for g in m.groups())
        lines = _read("scripts/runtime/envoy-entrypoint.sh").splitlines()
        self.assertTrue(lines[first - 1].startswith("# W1-F connect-time egress guard"), lines[first - 1])
        self.assertEqual(lines[last - 1], "done", f"line {last} is not the end of the set check")
        self.assertIn("is not in the internal4 set", lines[last - 2])
        block = "\n".join(lines[first - 1:last])
        for want in ('elements+=("$s")', 'elements+=("${BASH_REMATCH[1]}/32")', "meta nfproto ipv6 counter drop",
                     "ip daddr @internal4 meta l4proto tcp counter reject with tcp reset", "nft -f -",
                     "nft list set inet amastan_egress internal4"):
            self.assertIn(want, block, f"envoy-entrypoint.sh:{first}-{last}")
        guard = _read("sidecar/app/proxy_dest_guard.py").splitlines()
        self.assertTrue(guard[mark - 1].startswith("EGRESS_MARK = "), f"proxy_dest_guard.py:{mark}: {guard[mark - 1]}")


if __name__ == "__main__":
    unittest.main()
