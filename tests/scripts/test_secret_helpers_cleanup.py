#!/usr/bin/env python3
"""F-133 helpers must leave no secret on disk (CTO Wave 3 self-audit, P2).

scripts/lib/amastan-bearer-hdr.sh and scripts/lib/amastan-secret-env.sh are called the documented way,
`x="$(helper ...)"`. That runs the helper in a subshell, so a cleanup list kept in a shell array
never reached the caller and the EXIT trap removed nothing: bearer tokens, admin passwords and the
Redis password stayed in /tmp. Each test runs a real bash script with TMPDIR pointed at a private
directory and asserts that no file holding the secret is left after the script exits.
Run: python3 -m pytest -q tests/scripts/test_secret_helpers_cleanup.py
"""
from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BEARER = ROOT / "scripts/lib/amastan-bearer-hdr.sh"
SECRET_ENV = ROOT / "scripts/lib/amastan-secret-env.sh"
SECRET = "regress-f133-not-a-real-secret"


class SecretHelperCleanupTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.scratch = self.tmp / "tmpdir"
        self.scratch.mkdir()
        self.bin = self.tmp / "bin"
        self.bin.mkdir()

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run(self, body: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, TMPDIR=str(self.scratch), PATH=f"{self.bin}:{os.environ.get('PATH', '')}")
        return subprocess.run(["bash", "-c", body], env=env, capture_output=True, text=True, timeout=30)

    def _files_holding_secret(self) -> list[str]:
        hits = []
        for p in self.scratch.rglob("*"):
            if p.is_file() and SECRET in p.read_text(encoding="utf-8", errors="replace"):
                hits.append(str(p.relative_to(self.scratch)))
        return hits

    def _leftovers(self) -> list[str]:
        return sorted(str(p.relative_to(self.scratch)) for p in self.scratch.rglob("*"))

    def test_bearer_header_via_command_substitution_is_removed_at_exit(self) -> None:
        r = self._run(
            f'source "{BEARER}"; h="$(amastan_bearer_hdr "{SECRET}")"; '
            '[ -f "$h" ] || { echo "no header file"; exit 3; }; '
            'grep -q "^Authorization: Bearer " "$h" || exit 4; '
            'stat -c %a "$h"'
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.strip().splitlines()[-1], "600")
        self.assertEqual(self._files_holding_secret(), [], "bearer token left on disk after exit")
        self.assertEqual(self._leftovers(), [], "helper left files or directories behind")

    def test_env_file_via_command_substitution_is_removed_at_exit(self) -> None:
        r = self._run(
            f'source "{SECRET_ENV}"; f="$(amastan_env_file "ADMIN_PW={SECRET}" "X=1")"; '
            'grep -q "^ADMIN_PW=" "$f" || exit 4; stat -c %a "$f"'
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.strip().splitlines()[-1], "600")
        self.assertEqual(self._files_holding_secret(), [], "admin password left on disk after exit")
        self.assertEqual(self._leftovers(), [], "helper left files or directories behind")

    def test_redis_cli_helper_removes_password_file_right_after_the_call(self) -> None:
        # A docker stub records the --env-file it was given and whether the file still existed.
        stub = self.bin / "docker"
        stub.write_text(
            "#!/usr/bin/env bash\n"
            'while [ $# -gt 0 ]; do if [ "$1" = --env-file ]; then echo "$2" > "$TMPDIR/../envpath"; '
            'grep -q "^REDISCLI_AUTH=" "$2" && echo ok > "$TMPDIR/../sawpass"; fi; shift; done\n'
            "echo PONG\n"
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        r = self._run(
            f'source "{SECRET_ENV}"; REDIS_PASSWORD="{SECRET}"; '
            'out="$(amastan_docker_redis_cli some-redis PING)"; rc=$?; '
            'p="$(cat "$TMPDIR/../envpath")"; '
            '[ -e "$p" ] && echo STILL_THERE; echo "out=$out rc=$rc"'
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue((self.tmp / "sawpass").exists(), "docker exec did not get the password env file")
        self.assertIn("out=PONG rc=0", r.stdout)
        self.assertNotIn("STILL_THERE", r.stdout, "Redis password file outlived the redis-cli call")
        self.assertEqual(self._files_holding_secret(), [], "Redis password left on disk after exit")

    def test_redis_cli_helper_keeps_the_command_exit_status(self) -> None:
        stub = self.bin / "docker"
        stub.write_text("#!/usr/bin/env bash\nexit 7\n")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        r = self._run(f'source "{SECRET_ENV}"; REDIS_PASSWORD="{SECRET}"; amastan_docker_redis_cli r PING; echo "rc=$?"')
        self.assertIn("rc=7", r.stdout)
        self.assertEqual(self._files_holding_secret(), [])

    def test_existing_exit_trap_still_runs(self) -> None:
        r = self._run(
            f"trap 'echo CALLER_TRAP' EXIT; source \"{BEARER}\"; source \"{SECRET_ENV}\"; "
            f'h="$(amastan_bearer_hdr "{SECRET}")"; f="$(amastan_env_file "P={SECRET}")"; true'
        )
        self.assertIn("CALLER_TRAP", r.stdout)
        self.assertEqual(self._files_holding_secret(), [])
        self.assertEqual(self._leftovers(), [])

    def test_child_process_does_not_delete_the_parents_files(self) -> None:
        # A child bash that sources the helper again must use its own folder, not the parent's.
        r = self._run(
            f'source "{BEARER}"; h="$(amastan_bearer_hdr "{SECRET}")"; '
            f'bash -c \'source "{BEARER}"; x="$(amastan_bearer_hdr other)"\'; '
            '[ -f "$h" ] && echo PARENT_FILE_OK'
        )
        self.assertIn("PARENT_FILE_OK", r.stdout, r.stderr)
        self.assertEqual(self._files_holding_secret(), [])


if __name__ == "__main__":
    unittest.main()
