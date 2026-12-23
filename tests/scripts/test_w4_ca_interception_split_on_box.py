"""W4-CA round 5: interception CA split must be real on the box (prep order + no overwrite).

CTO fact at w4/ca 5a67b2ef: prep_tls runs tls-bootstrap before certs/tls-bump/ exists, so the
mint branch never fires; prep_tls_bump_ca then copies the appliance CA into tls-bump on every
start. These tests must FAIL there and PASS after the prep-order / no-copy fix.

Fake root only: COMPOSE and (when useful) prep_safe are stubbed the way other stack-prepare
tests do. No product compose up, no lab appliance.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh"
TLS_BOOTSTRAP = ROOT / "scripts/appliance/stack-prepare/tls-bootstrap.py"
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.crypto import APPLIANCE_CA_CN, INTERCEPTION_CA_CN, generate_ca_pem  # noqa: E402

MANAGER_UID = 10004
BUMP_GID = 10003
LEGACY_STATUS = (
    "Interception CA shared with appliance CA (legacy) — split through the CA transition"
)


def _code_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if not line.lstrip().startswith("#")]


def _functions(path: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for m in re.finditer(
        r"(?ms)^([A-Za-z_][A-Za-z0-9_]*)\(\) \{\n(.*?)^\}", path.read_text(encoding="utf-8")
    ):
        out[m.group(1)] = _code_lines(m.group(2))
    return out


def _steps(lines: list[str]) -> list[str]:
    return [line.split()[0] for line in lines if line.strip()]


def _tls_prep_steps() -> list[str]:
    """prep_tls / prep_tls_bump_ca in the order amastan_stack_prepare runs them."""
    steps = _steps(_functions(LIB)["amastan_stack_prepare"])
    out = [s for s in steps if s in ("prep_tls", "prep_tls_bump_ca")]
    assert out, "amastan_stack_prepare must call prep_tls / prep_tls_bump_ca"
    return out


def _cn(path: Path) -> str:
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def _spki(path: Path) -> bytes:
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    return cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _atomic_write(path: Path, data: str, mode: int) -> None:
    """Replace path even when it is mode 0440/0444 (matches stack-prepare rename-over)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(data, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _write_pair(dir_path: Path, pem: str, key: str) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)
    _atomic_write(dir_path / "ca.crt", pem, 0o444)
    _atomic_write(dir_path / "ca.key", key, 0o440)


def _stack_harness(tmp_path: Path) -> Path:
    """Build a fake /opt/amastan-like root with a COMPOSE stub that runs tls-bootstrap on the host."""
    box = tmp_path / "box"
    opt = box / "opt" / "amastan"
    certs = opt / "certs"
    bin_dir = box / "bin"
    certs.mkdir(parents=True)
    bin_dir.mkdir(parents=True)
    # Scripts are the repo checkout's (not copied), linked where an appliance has them, under the stack
    # root (ruling W9-1 GATE-EXEC: AMASTAN_STACK_PREPARE_DIR is test-gated; the library uses the fixed place).
    (opt / "scripts/appliance").mkdir(parents=True)
    (opt / "scripts/appliance/stack-prepare").symlink_to(ROOT / "scripts/appliance/stack-prepare")
    (opt / "scripts/runtime").symlink_to(ROOT / "scripts/runtime")
    compose = bin_dir / "compose-stub"
    compose.write_text(
        textwrap.dedent(
            f"""\
            #!/usr/bin/env bash
            set -euo pipefail
            ROOT={opt!s}
            REPO={ROOT!s}
            # "${{COMPOSE[@]}}" run … --entrypoint python3 cert-rotator /scripts/.../tls-bootstrap.py …
            args=("$@")
            script=""
            out_args=()
            i=0
            while (( i < ${{#args[@]}} )); do
              a="${{args[$i]}}"
              if [[ $a == *tls-bootstrap.py ]]; then
                script=$a
                ((i++)) || true
                while (( i < ${{#args[@]}} )); do
                  if [[ ${{args[$i]}} == --certs-dir ]]; then
                    out_args+=(--certs-dir "$ROOT/certs")
                    i=$((i + 2))
                    continue
                  fi
                  out_args+=("${{args[$i]}}")
                  i=$((i + 1))
                done
                break
              fi
              i=$((i + 1))
            done
            [[ -n $script ]] || {{ echo "compose-stub: no tls-bootstrap in: $*" >&2; exit 2; }}
            # Prefer the repo path (compose mounts /scripts; we are not in a container).
            exec python3 -I "$REPO/scripts/appliance/stack-prepare/tls-bootstrap.py" "${{out_args[@]}}"
            """
        ),
        encoding="utf-8",
    )
    os.chmod(compose, 0o755)
    # prep_safe stub: apply dir/set/copy with requested modes; record intended owners (no root).
    safe = bin_dir / "safe-owner-stub.py"
    safe.write_text(
        textwrap.dedent(
            """\
            #!/usr/bin/env python3
            import os, shutil, stat, sys
            from pathlib import Path

            def log_owner(base: str, rel: str, owner: str, mode: str) -> None:
                p = Path(base) / ".prep_safe_owners.log"
                with p.open("a", encoding="utf-8") as fh:
                    fh.write(f"{rel}|{owner}|{mode}\\n")

            def apply_mode(path: Path, mode: str) -> None:
                if mode != "-":
                    os.chmod(path, int(mode, 8))

            argv = sys.argv[1:]
            if not argv:
                sys.exit(2)
            cmd = argv[0]
            if cmd == "dir":
                base, rel, owner, mode = argv[1], argv[2], argv[3], argv[4]
                path = Path(base) / rel
                path.mkdir(parents=True, exist_ok=True)
                apply_mode(path, mode)
                # Keep setgid bit when requested (2750).
                if mode != "-" and (int(mode, 8) & stat.S_ISGID):
                    os.chmod(path, int(mode, 8))
                log_owner(base, rel, owner, mode)
            elif cmd == "set":
                base, owner, mode = argv[1], argv[2], argv[3]
                for rel in argv[4:]:
                    path = Path(base) / rel
                    if path.exists():
                        apply_mode(path, mode)
                        log_owner(base, rel, owner, mode)
            elif cmd == "copy":
                base, src_rel, dir_rel, name, owner, mode = argv[1:7]
                src = Path(base) / src_rel
                dest_dir = Path(base) / dir_rel
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest = dest_dir / name
                tmp = dest_dir / ("." + name + ".tmp")
                tmp.write_bytes(src.read_bytes())
                apply_mode(tmp, mode)
                os.replace(tmp, dest)
                log_owner(base, f"{dir_rel}/{name}", owner, mode)
            elif cmd == "read":
                sys.stdout.buffer.write((Path(argv[1]) / argv[2]).read_bytes())
            else:
                sys.exit(2)
            """
        ),
        encoding="utf-8",
    )
    os.chmod(safe, 0o755)
    return box


def _run_tls_prep(box: Path) -> subprocess.CompletedProcess[str]:
    """Run prep_tls / prep_tls_bump_ca in amastan_stack_prepare order against the fake root."""
    opt = box / "opt" / "amastan"
    steps = _tls_prep_steps()
    step_calls = "\n".join(f"  {s}" for s in steps)
    script = textwrap.dedent(
        f"""\
        set -euo pipefail
        ROOT={opt!s}
        export AMASTAN_STACK_PREPARE_DIR=$ROOT/scripts/appliance/stack-prepare
        export AMASTAN_STACK_PYTHON=python3
        export SWG_DATA_IP=10.0.3.15
        export SWG_MGMT_IP=10.0.2.15
        export CERT_ROTATOR_UID={MANAGER_UID}
        export TLS_BUMP_UID={BUMP_GID}
        COMPOSE=({box!s}/bin/compose-stub)
        log() {{ printf '%s\\n' "$*"; }}
        die() {{ printf 'DIE %s\\n' "$*" >&2; exit 1; }}
        source "$AMASTAN_STACK_PREPARE_DIR/lib-stack-prepare.sh"
        # Force the production owner string (prep_root_owner would yield "-" without root).
        prep_root_owner() {{ printf '%s' "{MANAGER_UID}:{BUMP_GID}"; }}
        # Use the test stub so we can assert intended owners without being root.
        prep_safe() {{
          local rc=0 out
          out=$(python3 -I {box!s}/bin/safe-owner-stub.py "$@" 2>&1) || rc=$?
          ((rc == 0)) && return 0
          printf '%s\\n' "$out" >&2
          return "$rc"
        }}
        prep_safe_read() {{
          python3 -I {box!s}/bin/safe-owner-stub.py read "$1" "$2"
        }}
        {step_calls}
        """
    )
    return subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(ROOT),
    )


def _owner_log(certs: Path) -> list[tuple[str, str, str]]:
    path = certs / ".prep_safe_owners.log"
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        rel, owner, mode = line.split("|", 2)
        rows.append((rel, owner, mode))
    return rows


def test_stack_prepare_creates_tls_bump_before_tls_bootstrap():
    """Static: tls-bump/ must exist before the compose run that executes tls-bootstrap."""
    steps = _tls_prep_steps()
    assert "prep_tls_bump_ca" in steps and "prep_tls" in steps
    assert steps.index("prep_tls_bump_ca") < steps.index("prep_tls"), (
        "prep_tls_bump_ca must run before prep_tls so tls-bootstrap can mint the interception CA",
        steps,
    )


def test_fresh_install_mints_split_interception_ca(tmp_path: Path):
    """(a) Fresh install: after prep, tls-bump CN is Amastan Interception CA; key differs; modes/owners."""
    box = _stack_harness(tmp_path)
    certs = box / "opt" / "amastan" / "certs"
    r = _run_tls_prep(box)
    assert r.returncode == 0, r.stdout + "\n" + r.stderr

    bump_crt = certs / "tls-bump" / "ca.crt"
    bump_key = certs / "tls-bump" / "ca.key"
    assert bump_crt.is_file() and bump_key.is_file()
    assert _cn(bump_crt) == INTERCEPTION_CA_CN, (
        f"fresh tls-bump CN must be {INTERCEPTION_CA_CN!r}, got {_cn(bump_crt)!r}"
    )
    assert _cn(certs / "ca.crt") == APPLIANCE_CA_CN
    assert bump_key.read_bytes() != (certs / "ca.key").read_bytes(), (
        "interception key must differ from appliance ca.key"
    )
    assert _spki(bump_crt) != _spki(certs / "ca.crt"), "interception public key must differ"
    assert _mode(bump_key) == 0o440
    assert _mode(bump_crt) == 0o444
    assert _mode(certs / "tls-bump") == 0o2750

    owners = _owner_log(certs)
    assert any(rel == "tls-bump" and owner == f"{MANAGER_UID}:{BUMP_GID}" and mode == "2750"
               for rel, owner, mode in owners), owners
    assert any(rel == "tls-bump/ca.key" and owner == f"{MANAGER_UID}:{BUMP_GID}" and mode == "0440"
               for rel, owner, mode in owners), owners
    assert any(rel == "tls-bump/ca.crt" and owner == f"{MANAGER_UID}:{BUMP_GID}" and mode == "0444"
               for rel, owner, mode in owners), owners


def test_second_stack_start_leaves_split_pair_byte_identical(tmp_path: Path):
    """(b) Second stack start must not change an existing interception pair.

    Mutation: re-insert an unconditional appliance→tls-bump copy in prep_tls_bump_ca and this
    test fails (pair overwritten with the appliance CA).
    """
    box = _stack_harness(tmp_path)
    certs = box / "opt" / "amastan" / "certs"
    r1 = _run_tls_prep(box)
    assert r1.returncode == 0, r1.stdout + "\n" + r1.stderr
    # If the first start still copied the appliance CA, force a real split so the second-start
    # overwrite check is meaningful against today's bug (and against a re-inserted copy).
    if _spki(certs / "tls-bump" / "ca.crt") == _spki(certs / "ca.crt"):
        pem, key = generate_ca_pem(common_name=INTERCEPTION_CA_CN, valid_days=30, key_size=2048)
        _write_pair(certs / "tls-bump", pem, key)
        os.chmod(certs / "tls-bump", 0o2750)

    before_crt = (certs / "tls-bump" / "ca.crt").read_bytes()
    before_key = (certs / "tls-bump" / "ca.key").read_bytes()
    assert before_key != (certs / "ca.key").read_bytes()

    r2 = _run_tls_prep(box)
    assert r2.returncode == 0, r2.stdout + "\n" + r2.stderr
    assert (certs / "tls-bump" / "ca.crt").read_bytes() == before_crt
    assert (certs / "tls-bump" / "ca.key").read_bytes() == before_key


def test_legacy_shared_pair_stays_and_status_says_legacy(tmp_path: Path):
    """(c) Legacy box (tls-bump holds a copy of the appliance CA) stays byte-identical; status = legacy."""
    from certmgmt.crypto import issue_leaf_pem

    box = _stack_harness(tmp_path)
    certs = box / "opt" / "amastan" / "certs"
    pem, key = generate_ca_pem(common_name=APPLIANCE_CA_CN, valid_days=30, key_size=2048)
    (certs / "ca.crt").write_text(pem, encoding="utf-8")
    (certs / "ca.key").write_text(key, encoding="utf-8")
    os.chmod(certs / "ca.key", 0o600)
    # Real leaves so prep_tls early-returns (upgrade path: no re-bootstrap).
    leaf, leaf_key = issue_leaf_pem(
        "10.0.3.15", certs / "ca.crt", certs / "ca.key",
        dns_sans=["swg.local"], ip_sans=["10.0.3.15"], validity_days=30,
    )
    (certs / "server.crt").write_text(leaf, encoding="utf-8")
    (certs / "server.key").write_text(leaf_key, encoding="utf-8")
    (certs / "sidecar-8443.pem").write_text(leaf_key + leaf, encoding="utf-8")
    _write_pair(certs / "tls-bump", pem, key)
    os.chmod(certs / "tls-bump", 0o2750)

    before_crt = (certs / "tls-bump" / "ca.crt").read_bytes()
    before_key = (certs / "tls-bump" / "ca.key").read_bytes()
    assert _spki(certs / "tls-bump" / "ca.crt") == _spki(certs / "ca.crt")

    r = _run_tls_prep(box)
    assert r.returncode == 0, r.stdout + "\n" + r.stderr
    assert (certs / "tls-bump" / "ca.crt").read_bytes() == before_crt
    assert (certs / "tls-bump" / "ca.key").read_bytes() == before_key

    status = ca_lifecycle.interception_ca_status(certs)
    assert status.get("legacy_shared") is True
    assert status.get("message") == LEGACY_STATUS
    assert "split" not in (status.get("state") or "").lower()


def test_ca_lifecycle_activation_split_leaves_bump_legacy_copies(tmp_path: Path):
    """(d) Activation: split box → tls-bump byte-identical; legacy box → today's copy behaviour."""
    # --- split box ---
    split = tmp_path / "split" / "certs"
    split.mkdir(parents=True)
    apem, akey = generate_ca_pem(common_name=APPLIANCE_CA_CN, valid_days=30, key_size=2048)
    ipem, ikey = generate_ca_pem(common_name=INTERCEPTION_CA_CN, valid_days=30, key_size=2048)
    (split / "ca.crt").write_text(apem)
    (split / "ca.key").write_text(akey)
    os.chmod(split / "ca.key", 0o600)
    bump = split / "tls-bump"
    _write_pair(bump, ipem, ikey)
    os.chmod(bump, 0o2750)
    before_crt, before_key = (bump / "ca.crt").read_bytes(), (bump / "ca.key").read_bytes()

    ca_lifecycle.start_ca_rotation(
        ca_cert=split / "ca.crt",
        ca_key=split / "ca.key",
        body={"common_name": APPLIANCE_CA_CN, "key_size": 2048},
    )
    meta = ca_lifecycle.confirm_ca_rotation(ca_cert=split / "ca.crt", ca_key=split / "ca.key")
    assert meta["status"] == "activated"
    assert (bump / "ca.crt").read_bytes() == before_crt
    assert (bump / "ca.key").read_bytes() == before_key
    assert _cn(bump / "ca.crt") == INTERCEPTION_CA_CN

    # --- legacy shared box (today: activation copies the new appliance CA into tls-bump) ---
    legacy = tmp_path / "legacy" / "certs"
    legacy.mkdir(parents=True)
    lpem, lkey = generate_ca_pem(common_name="Active CA", valid_days=30, key_size=2048)
    (legacy / "ca.crt").write_text(lpem)
    (legacy / "ca.key").write_text(lkey)
    os.chmod(legacy / "ca.key", 0o600)
    lbump = legacy / "tls-bump"
    _write_pair(lbump, lpem, lkey)
    os.chmod(lbump, 0o2750)
    old_fp = _spki(lbump / "ca.crt")

    ca_lifecycle.start_ca_rotation(
        ca_cert=legacy / "ca.crt",
        ca_key=legacy / "ca.key",
        body={"common_name": "Next CA", "key_size": 2048},
    )
    meta2 = ca_lifecycle.confirm_ca_rotation(ca_cert=legacy / "ca.crt", ca_key=legacy / "ca.key")
    assert meta2["status"] == "activated"
    assert (lbump / "ca.key").read_bytes() == (legacy / "ca.key").read_bytes()
    assert _spki(lbump / "ca.crt") == _spki(legacy / "ca.crt") != old_fp
