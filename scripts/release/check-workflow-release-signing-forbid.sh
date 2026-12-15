#!/usr/bin/env bash
# F-024: any GitHub Actions job that invokes sign-release-blob must set
# AMASTAN_RELEASE_SIGNING=forbid at job level (CI must not hold the release key).
# A single stub step may override to empty only when that same step mints a
# throwaway key with mktemp. Decoy step env, run: text, and comments never count.
set -euo pipefail

die() { printf 'check-workflow-release-signing-forbid: %s\n' "$*" >&2; exit 1; }
log() { printf 'check-workflow-release-signing-forbid: %s\n' "$*" >&2; }

WF_DIR=""

usage() {
  cat <<'EOF'
Usage: check-workflow-release-signing-forbid.sh --workflows-dir DIR

Parses workflow YAML. If a job has any step whose run: invokes sign-release-blob,
that job must set env.AMASTAN_RELEASE_SIGNING=forbid at job level. At most one
step may override that env, and only when its run: also contains mktemp.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workflows-dir) shift; WF_DIR=${1:?}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n $WF_DIR ]] || die "--workflows-dir is required"
[[ -d $WF_DIR ]] || die "workflows dir not found: $WF_DIR"

python3 -c 'import yaml' 2>/dev/null || die "PyYAML required (python3 -c 'import yaml')"

# shellcheck disable=SC2016
result=$(WF_DIR="$WF_DIR" python3 - <<'PY'
from __future__ import annotations

import os
import sys
from pathlib import Path

import yaml

wf_dir = Path(os.environ["WF_DIR"])
bad = 0
checked = 0
SIGNER = "sign-release-blob"


def step_run_text(step: object) -> str:
    if not isinstance(step, dict):
        return ""
    run = step.get("run")
    if run is None:
        return ""
    return run if isinstance(run, str) else str(run)


def step_calls_signer(step: object) -> bool:
    return SIGNER in step_run_text(step)


def step_env(step: object) -> dict:
    if not isinstance(step, dict):
        return {}
    env = step.get("env") or {}
    return env if isinstance(env, dict) else {}


def is_forbid(val: object) -> bool:
    return isinstance(val, str) and val.strip() == "forbid"


def is_stub_override(val: object) -> bool:
    # Empty string (or whitespace) clears job forbid for throwaway stub keys only.
    return isinstance(val, str) and val.strip() == ""


def scan_file(path: Path) -> None:
    global bad, checked
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        print(f"check-workflow-release-signing-forbid: YAML_ERROR {path}: {exc}", file=sys.stderr)
        bad = 1
        return
    if not isinstance(doc, dict):
        return
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps") or []
        if not isinstance(steps, list):
            continue
        signer_steps = [s for s in steps if step_calls_signer(s)]
        if not signer_steps:
            continue
        checked += 1
        job_env = job.get("env") or {}
        if not isinstance(job_env, dict) or not is_forbid(job_env.get("AMASTAN_RELEASE_SIGNING")):
            print(
                f"check-workflow-release-signing-forbid: MISSING_FORBID {path} job={job_id} "
                "references sign-release-blob without job-level AMASTAN_RELEASE_SIGNING: forbid",
                file=sys.stderr,
            )
            bad = 1
            continue
        overrides = []
        for idx, step in enumerate(steps):
            env = step_env(step)
            if "AMASTAN_RELEASE_SIGNING" not in env:
                continue
            val = env.get("AMASTAN_RELEASE_SIGNING")
            if is_forbid(val):
                # Step-level forbid is fine but never satisfies the job-level rule (already ok).
                continue
            if not is_stub_override(val):
                print(
                    f"check-workflow-release-signing-forbid: BAD_OVERRIDE {path} job={job_id} "
                    f"step[{idx}]: AMASTAN_RELEASE_SIGNING override must be empty for stub keys "
                    f"(got {val!r})",
                    file=sys.stderr,
                )
                bad = 1
                continue
            overrides.append((idx, step))
        if len(overrides) > 1:
            print(
                f"check-workflow-release-signing-forbid: MULTI_STUB_OVERRIDE {path} job={job_id}: "
                "at most one stub step may clear AMASTAN_RELEASE_SIGNING",
                file=sys.stderr,
            )
            bad = 1
            continue
        if len(overrides) == 1:
            idx, step = overrides[0]
            run = step_run_text(step)
            if "mktemp" not in run:
                print(
                    f"check-workflow-release-signing-forbid: STUB_OVERRIDE_NO_MKTEMP {path} "
                    f"job={job_id} step[{idx}]: stub override must mint a throwaway key with mktemp "
                    "in the same step",
                    file=sys.stderr,
                )
                bad = 1
                continue
            if SIGNER not in run:
                print(
                    f"check-workflow-release-signing-forbid: STUB_OVERRIDE_NO_SIGNER {path} "
                    f"job={job_id} step[{idx}]: stub override step must invoke sign-release-blob",
                    file=sys.stderr,
                )
                bad = 1


for path in sorted(wf_dir.rglob("*")):
    if path.suffix not in {".yml", ".yaml"} or not path.is_file():
        continue
    scan_file(path)

print(f"{checked} {bad}")
PY
) || die "YAML forbid scan failed"

checked=${result%% *}
bad=${result##* }

if [[ $checked -eq 0 ]]; then
  log "OK 0 signer job(s) under $WF_DIR"
  exit 0
fi
if [[ $bad -ne 0 ]]; then
  die "one or more jobs call sign-release-blob without a valid AMASTAN_RELEASE_SIGNING=forbid setup"
fi
log "OK $checked signer job(s) set AMASTAN_RELEASE_SIGNING=forbid under $WF_DIR"
