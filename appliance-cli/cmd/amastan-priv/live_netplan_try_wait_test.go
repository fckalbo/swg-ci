package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

func TestNetplanTryNeverAppliesTimeout(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)

	script := filepath.Join(root, "fake-netplan-stall.sh")
	scriptBody := "#!/bin/sh\ncase \"$1\" in\n" +
		"try) while true; do sleep 1; done ;;\n" +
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
	_ = os.WriteFile(filepath.Join(stateDir, "probe-gateway"), []byte("192.168.122.1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stateDir, "probe-mgmt"), []byte("192.168.122.39\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stateDir, "probe-nic"), []byte("enp1s0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stateDir, "netplan-desired.yaml"), []byte("network:\n  version: 2\n"), 0o644)

	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_APPLY_STATEDIR", stateDir)
	t.Setenv("AMASTAN_NETPLAN_BIN", script)
	t.Setenv("AMASTAN_NETPLAN_TRY_WAIT_MS", "400")
	t.Setenv("AMASTAN_NETPLAN_TRY_READY", filepath.Join(root, "never.ready"))
	t.Setenv("AMASTAN_PRIV_AUDIT", filepath.Join(root, "priv.log"))

	start := time.Now()
	err := liveNetplanApply("/etc/netplan/99-amastan.yaml")
	if err == nil {
		t.Fatal("expected timeout")
	}
	if !strings.Contains(err.Error(), "timed out waiting for management address") {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) < 350*time.Millisecond {
		t.Fatalf("timeout too fast: %v", time.Since(start))
	}
	audit, _ := os.ReadFile(filepath.Join(root, "priv.log"))
	if !strings.Contains(string(audit), "netplan try reverted") {
		t.Fatalf("audit: %s", audit)
	}
}

func TestNetplanTryProbeAuditLines(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)

	tryReady := filepath.Join(root, "ready")
	script := filepath.Join(root, "fake-netplan.sh")
	_ = os.WriteFile(script, []byte("#!/bin/sh\ncase \"$1\" in\n"+
		"try) trap 'exit 0' USR1\ntouch \""+tryReady+"\"\n"+
		"while true;do sleep 1;done;;\n"+
		"generate|apply);;\n*)exit 1;;\nesac\n"), 0o755)

	stateDir := filepath.Join(root, "run", "amastan")
	_ = os.MkdirAll(stateDir, 0o755)
	_ = os.WriteFile(filepath.Join(stateDir, "probe-gateway"), []byte("127.0.0.1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stateDir, "probe-mgmt"), []byte("127.0.0.1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stateDir, "probe-nic"), []byte("lo\n"), 0o644)

	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_APPLY_STATEDIR", stateDir)
	t.Setenv("AMASTAN_NETPLAN_BIN", script)
	t.Setenv("AMASTAN_NETPLAN_TRY_READY", tryReady)
	t.Setenv("AMASTAN_PING_BIN", filepath.Join(root, "ping.sh"))
	_ = os.WriteFile(filepath.Join(root, "ping.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	t.Setenv("AMASTAN_PRIV_AUDIT", filepath.Join(root, "priv.log"))

	target := filepath.Join(root, "etc/netplan/99-amastan.yaml")
	_ = os.MkdirAll(filepath.Dir(target), 0o755)
	_ = os.WriteFile(target, []byte("network:\n  version: 2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(stateDir, "netplan-desired.yaml"), []byte("network:\n  version: 2\n"), 0o644)

	if err := liveNetplanApply("/etc/netplan/99-amastan.yaml"); err != nil {
		t.Fatal(err)
	}
	audit, _ := os.ReadFile(filepath.Join(root, "priv.log"))
	body := string(audit)
	if !strings.Contains(body, "probe gateway=") {
		t.Fatalf("missing gateway probe audit: %q", body)
	}
	if !strings.Contains(body, "probe mgmt=") {
		t.Fatalf("missing mgmt probe audit: %q", body)
	}
	if !strings.Contains(body, "netplan try accepted") {
		t.Fatalf("missing accept audit: %q", body)
	}
	_ = priv.ResolveNetplanTryReadyPath()
}
