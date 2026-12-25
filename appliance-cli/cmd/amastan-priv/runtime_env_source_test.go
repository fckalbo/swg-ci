package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func livePrivTestRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_PRIV_DRY", "")
	t.Setenv("AMASTAN_PRIV_AUDIT", filepath.Join(root, "priv.log"))
	return root
}

// r1-rc8 review B1: amastan-stack-up sources runtime.env under set -euo pipefail.
// An unquoted SWG_COMPOSE_CMD made bash run "compose" and exit 127.
func TestRuntimeEnvWrittenByRuntimeSetIsBashSourceable(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	cmd := "docker compose -p amastan-community -f docker-compose.yml --profile mod-rbi"
	for _, kv := range []string{
		"SWG_MGMT_IP=10.0.2.15",
		"SWG_COMPOSE_CMD=" + cmd,
		"SWG_DATA_DISK=none",
		"SWG_DATA_ROOT=/var/lib/amastan",
		"SWG_COMPOSE_CMD=" + cmd, // second write: read back and rewrite must keep one quoting layer
	} {
		if code := run([]string{"runtime-set", kv}); code != 0 {
			t.Fatalf("runtime-set %s: code=%d", kv, code)
		}
	}
	envPath := filepath.Join(root, "etc/amastan/runtime.env")
	sh := exec.Command("bash", "-c", `set -euo pipefail; source "$1"; printf '%s|%s|%s' "$SWG_COMPOSE_CMD" "$SWG_MGMT_IP" "$SWG_DATA_DISK"`, "_", envPath)
	out, err := sh.CombinedOutput()
	if err != nil {
		body, _ := os.ReadFile(envPath)
		t.Fatalf("source runtime.env: %v: %s\n%s", err, out, body)
	}
	if got, want := string(out), cmd+"|10.0.2.15|none"; got != want {
		t.Fatalf("sourced %q, want %q", got, want)
	}
}

// r1-rc8 review B2: the image ships chrony (it replaces systemd-timesyncd).
func TestSetNTPWritesChronySources(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	if code := run([]string{"set-ntp", "pool.ntp.org", "10.0.2.2"}); code != 0 {
		t.Fatalf("code=%d", code)
	}
	b, err := os.ReadFile(filepath.Join(root, "etc/chrony/sources.d/amastan.sources"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"server pool.ntp.org iburst", "server 10.0.2.2 iburst"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("missing %q in %s", want, b)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "etc/systemd/timesyncd.conf.d")); err == nil {
		t.Fatal("must not write timesyncd config (not installed on the image)")
	}
}
