"""W5F-PG: the stack start leaves Keycloak's database volume to its Postgres image.

keycloak-db runs postgres:16-alpine. Its entrypoint starts as root and gives PGDATA to the image's
own postgres user (uid 70 on Alpine) each time the container starts. The named-volume step of
stack-prepare also changed the owner of keycloak_pgdata, to uid 999, on every stack start. At boot
that was harmless (the database starts after the step and takes its files back), but a stack
restart while keycloak-db kept running left Postgres unable to open its own files (lab1,
2026-12-20: 'could not open file "global/pg_filenode.map": Permission denied'; Keycloak answered
500, the directory client got no token, Windows sign-in and the Directory page stopped working).

The step must list and touch only the volumes our own processes write (sidecar and certificate
manager uids), never the database's.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
COMPOSE = ROOT / "docker-compose.yml"

MODEL = {
    "name": "amastan-community",
    "services": {
        "keycloak-db": {
            "image": "postgres:16-alpine",
            "volumes": [
                {"type": "volume", "source": "keycloak_pgdata", "target": "/var/lib/postgresql/data"}
            ],
        },
        "sidecar-a": {
            "image": "amastan/sidecar:test",
            "user": "10005:10005",
            "volumes": [{"type": "volume", "source": "backup_data", "target": "/var/lib/swg-backups"}],
        },
    },
    "volumes": {"keycloak_pgdata": {}, "backup_data": {}},
}


class KeycloakPgdataOwner(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, model: dict, call: str) -> tuple[subprocess.CompletedProcess, str, str]:
        """Source the library with a fixed compose model and a fake docker that records every call."""
        model_file = self.tmp / "model.json"
        model_file.write_text(json.dumps(model), encoding="utf-8")
        calls = self.tmp / "docker-calls.txt"
        logf = self.tmp / "log.txt"
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir(exist_ok=True)
        fake = bin_dir / "docker"
        # Every volume exists and is a plain local volume under Docker's own folder.
        root = self.tmp / "docker-root"
        fake.write_text(
            f"""#!/usr/bin/env bash
echo "$*" >> {calls}
if [[ ${{1:-}} == info ]]; then echo {root}; exit 0; fi
if [[ ${{1:-}} == volume && ${{2:-}} == inspect ]]; then
  vol=${{@: -1}}
  mkdir -p {root}/volumes/"$vol"/_data
  if [[ ${{3:-}} == -f ]]; then echo "local|null|{root}/volumes/$vol/_data"; fi
  exit 0
fi
exit 0
""",
            encoding="utf-8",
        )
        os.chmod(fake, 0o755)
        script = self.tmp / "run.sh"
        script.write_text(
            f"""set -euo pipefail
export PATH={bin_dir}:$PATH
ROOT={self.tmp / "stack"}
mkdir -p "$ROOT"
log() {{ printf '%s\\n' "$*" >> {logf}; }}
die() {{ echo "$*" >&2; exit 1; }}
# shellcheck source=/dev/null
source {LIB}
prep_compose_model() {{ cat {model_file}; }}
{call}
""",
            encoding="utf-8",
        )
        proc = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=60)
        read = lambda p: p.read_text(encoding="utf-8") if p.exists() else ""  # noqa: E731
        return proc, read(calls), read(logf)

    def test_database_volume_is_not_listed(self) -> None:
        proc, _, _ = self._run(MODEL, "prep_nonroot_volumes")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        self.assertNotIn("keycloak_pgdata", proc.stdout, lines)
        # Our own volumes are still taken over.
        self.assertIn("amastan-community_backup_data 10005 sidecar-a:/var/lib/swg-backups", lines)

    def test_ownership_step_never_touches_the_database_volume(self) -> None:
        only_db = {
            "name": MODEL["name"],
            "services": {"keycloak-db": MODEL["services"]["keycloak-db"]},
            "volumes": {"keycloak_pgdata": {}},
        }
        proc, calls, log = self._run(only_db, "prep_nonroot_volume_ownership")
        self.assertEqual(proc.returncode, 0, proc.stderr + log)
        self.assertNotIn("keycloak_pgdata", calls)
        self.assertNotIn("keycloak_pgdata", log)

    def test_compose_names_the_image_that_owns_its_data(self) -> None:
        """The comment next to keycloak-db must not send a reader back to uid 999."""
        text = COMPOSE.read_text(encoding="utf-8")
        start = text.index("\n  keycloak-db:\n")
        block = text[start : text.index("\n  keycloak:\n", start)]
        self.assertIn("postgres:16-alpine@", block)
        self.assertNotIn("999", block)


if __name__ == "__main__":
    unittest.main()
