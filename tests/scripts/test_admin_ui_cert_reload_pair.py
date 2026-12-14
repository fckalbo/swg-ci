"""P3: Admin UI reload waits until cert and key form a matching pair."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / "admin-ui/docker-entrypoint.sh"


def test_admin_ui_reload_requires_matching_cert_and_key():
    text = ENTRY.read_text(encoding="utf-8")
    assert "nginx -s reload" in text
    # nginx itself must accept the pair before the reload (`nginx -t` fails on a half-written
    # file or a key that does not belong to the certificate). No openssl command: the image
    # does not have one, and a check that needs it would never reload.
    loop = text[text.index("main_pid=$$"):]
    assert "nginx -t -q" in loop and loop.index("nginx -t -q") < loop.index("nginx -s reload")
    assert "openssl " not in loop.replace("no openssl", "")
    # Contents are compared, not one-second timestamps (two replacements within one second).
    assert "sha256sum" in loop and "stat -c %Y" not in loop
    # The watcher is never switched off by a PID test or an environment variable (an init
    # process in front of nginx would silently stop certificate reloads). It detaches from the
    # caller's pipes and ends when the process the script execs is gone.
    assert "ADMIN_UI_CERT_WATCH" not in text and '"$$" -eq 1' not in text
    assert 'kill -0 "$main_pid"' in text and "</dev/null >/dev/null 2>&1 &" in text


def test_watcher_ends_with_a_short_lived_invocation(tmp_path):
    """Run the real script with `true`: it returns at once and leaves no watcher behind."""
    import os
    import shutil
    import subprocess
    import time

    # The watcher part only, exactly as in the script, with a main process that exits at once.
    text = ENTRY.read_text(encoding="utf-8")
    start = text.index("    main_pid=$$")
    end = text.index("    ) </dev/null >/dev/null 2>&1 &") + len("    ) </dev/null >/dev/null 2>&1 &")
    marker = tmp_path / "watcher.pid"
    block = text[start:end].replace("    (\n", f"    (\n        echo $BASHPID > {marker}\n", 1)
    script = tmp_path / "w.sh"
    script.write_text(
        "#!/bin/bash\n"
        f"watch_cert={tmp_path}/c.crt\nwatch_key={tmp_path}/c.key\n" + block + "\nexec true\n",
        encoding="utf-8",
    )
    t0 = time.time()
    subprocess.run(["bash", str(script)], check=True, timeout=10, capture_output=True)
    assert time.time() - t0 < 5, "the invocation must not wait for the watcher"
    pid = int(marker.read_text().strip())
    deadline = time.time() + 8
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.25)
    os.kill(pid, 9)
    raise AssertionError("the watcher was still running 8 s after its server process ended")
