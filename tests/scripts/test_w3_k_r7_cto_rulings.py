"""W3-K round 7 CTO rulings: mongo-rs-init retries a transient account upsert.

A brief NotWritablePrimary / connection blip must not leave content workers (and HA
sidecars) down until a manual re-run. Missing password keys still fail at once.
No Docker: mongosh is a stub on PATH; sleep is a no-op so backoff is instant.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INIT_SCRIPT = ROOT / "scripts/runtime/mongo-rs-init-compose.sh"

PASSWORD_KEYS = (
    "MONGODB_DLP_ENGINE_PASSWORD",
    "MONGODB_DLP_WORKER_PASSWORD",
    "MONGODB_SAAS_POSTURE_WORKER_PASSWORD",
    "MONGODB_MAIL_ENGINE_PASSWORD",
    # Ruling W9-1 ACCOUNTS (as W9-1 R3): the SIEM exporter's account.
    "MONGODB_SIEM_EXPORTER_PASSWORD",
)
FIXTURE_PW = {k: f"fixture-{k.lower()}-pw" for k in PASSWORD_KEYS}


def _run_init(tmp_path: Path, pw: dict[str, str], mongosh_body: str) -> subprocess.CompletedProcess[str]:
    fake = tmp_path / "bin"
    fake.mkdir()
    log = tmp_path / "mongosh.log"
    log.write_text("", encoding="utf-8")
    state = tmp_path / "mongosh.state"
    state.write_text("0", encoding="utf-8")
    (fake / "mongosh").write_text(mongosh_body.format(log=log, state=state), encoding="utf-8")
    (fake / "mongosh").chmod(0o755)
    (fake / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (fake / "sleep").chmod(0o755)
    env = {
        "PATH": f"{fake}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "MONGOSH_LOG": str(log),
        "MONGOSH_STATE": str(state),
        "MONGODB_ROOT_USER": "fixture_root",
        "MONGODB_ROOT_PASSWORD": "fixture-root-pw",
        "MONGO_RS_SINGLE_MEMBER": "1",
    }
    env.update(pw)
    return subprocess.run(
        ["bash", str(INIT_SCRIPT)],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def _accounts_call_count(tmp_path: Path) -> int:
    log = tmp_path / "mongosh.log"
    if not log.is_file():
        return 0
    return sum(1 for line in log.read_text(encoding="utf-8").splitlines() if line.strip() == "accounts")


# mongosh stub: PRIMARY checks succeed; the accounts --eval is controlled by the body.
_STUB_HEAD = r"""#!/usr/bin/env bash
set -euo pipefail
log="{log}"
state_file="{state}"
is_accounts=0
for a in "$@"; do
  case "$a" in
    *AMASTAN_CONTENT_ACCOUNTS*|*createRole*|*updateUser*) is_accounts=1 ;;
  esac
done
if [[ "$is_accounts" -eq 0 ]]; then
  # PRIMARY check / status: succeed and print a PRIMARY so the script takes the restart path.
  echo "mongo-rs-0:27017"
  echo "call" >>"$log"
  cat >/dev/null || true
  exit 0
fi
echo "accounts" >>"$log"
n=$(cat "$state_file")
echo $((n + 1)) >"$state_file"
cat >/dev/null || true
"""


def test_init_retries_one_transient_account_failure_then_succeeds(tmp_path: Path) -> None:
    """A single NotWritablePrimary on the upsert is retried; the job exits 0."""
    body = _STUB_HEAD + r"""
if [[ "$n" -eq 0 ]]; then
  echo "ERROR: content account swg_dlp_engine (dlp-engine): NotWritablePrimary: not primary" >&2
  exit 1
fi
echo "content account swg_dlp_engine (dlp-engine): updated"
exit 0
"""
    proc = _run_init(tmp_path, dict(FIXTURE_PW), body)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _accounts_call_count(tmp_path) == 2, "one transient failure then one success"
    for value in (*FIXTURE_PW.values(), "fixture-root-pw"):
        assert value not in proc.stdout + proc.stderr


def test_init_persistent_account_failure_exits_after_retries(tmp_path: Path) -> None:
    """The same transient error every time exhausts the bounded retries and exits 1."""
    body = _STUB_HEAD + r"""
echo "ERROR: content account swg_dlp_engine (dlp-engine): NotWritablePrimary: not primary" >&2
exit 1
"""
    proc = _run_init(tmp_path, dict(FIXTURE_PW), body)
    assert proc.returncode != 0, "persistent upsert failure must fail the init job"
    assert _accounts_call_count(tmp_path) >= 5, (
        f"expected at least 5 account attempts, got {_accounts_call_count(tmp_path)}"
    )
    assert re.search(r"ERROR:.*content workers' Mongo accounts", proc.stderr), proc.stderr
    for value in (*FIXTURE_PW.values(), "fixture-root-pw"):
        assert value not in proc.stdout + proc.stderr


def test_init_missing_password_still_fails_before_any_mongosh(tmp_path: Path) -> None:
    """require_content_account_passwords stays fail-fast; no retry, no mongosh."""
    pw = dict(FIXTURE_PW)
    del pw["MONGODB_DLP_ENGINE_PASSWORD"]
    body = _STUB_HEAD + "exit 0\n"
    proc = _run_init(tmp_path, pw, body)
    assert proc.returncode != 0
    assert re.search(r"ERROR: .*MONGODB_DLP_ENGINE_PASSWORD", proc.stderr), proc.stderr
    assert _accounts_call_count(tmp_path) == 0
    log = tmp_path / "mongosh.log"
    assert not log.is_file() or log.read_text(encoding="utf-8").strip() == ""
