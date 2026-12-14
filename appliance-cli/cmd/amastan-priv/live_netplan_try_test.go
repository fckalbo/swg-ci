package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestNetplanTrySIGUSR1AfterProbe(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)

	logPath := filepath.Join(root, "try.log")
	probeMarker := filepath.Join(root, "probe.done")
	tryReady := filepath.Join(root, "netplan-try.ready")
	script := filepath.Join(root, "fake-netplan.sh")
	scriptBody := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		// The traps are installed before the ready file appears: the caller signals as soon as it
		// sees the file, and a USR1 that arrives before the trap kills the shell (this test
		// failed that way under load: "signal: user defined signal 1").
		"try)\n  echo waiting >>\"" + logPath + "\"\n  sleep 2\n" +
		"  trap 'if [ -f \"" + probeMarker + "\" ]; then echo confirm_after_probe >>\"" + logPath + "\"; else echo confirm_before_probe >>\"" + logPath + "\"; fi; exit 0' USR1\n" +
		"  trap 'echo rejected >>\"" + logPath + "\"; exit 1' INT\n" +
		"  touch \"" + tryReady + "\"\n" +
		"  while true; do sleep 1; done ;;\n" +
		"generate|apply) ;;\n" +
		"*) exit 1;;\n" +
		"esac\n"
	if err := os.WriteFile(script, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(root, "run", "amastan")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(stateDir, "probe-gateway"), []byte("192.0.2.1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stateDir, "probe-mgmt"), []byte("192.0.2.10\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stateDir, "netplan-desired.yaml"), []byte("network:\n  version: 2\n"), 0o644)

	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_APPLY_STATEDIR", stateDir)
	t.Setenv("AMASTAN_NETPLAN_BIN", script)
	t.Setenv("AMASTAN_NETPLAN_TRY_READY", tryReady)
	t.Setenv("AMASTAN_PROBE_MARKER", probeMarker)

	dest := "/etc/netplan/99-amastan.yaml"
	if err := liveNetplanWrite(dest); err != nil {
		t.Fatal(err)
	}
	if err := liveNetplanApply(dest); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(body)
	if strings.Contains(log, "confirm_before_probe") {
		t.Fatalf("USR1 before probe: %s", log)
	}
	if !strings.Contains(log, "confirm_after_probe") {
		t.Fatalf("missing confirm_after_probe: %s", log)
	}
}
