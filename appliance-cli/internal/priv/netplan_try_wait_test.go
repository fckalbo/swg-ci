package priv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func enableNetplanWaitTest(t *testing.T) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_NETPLAN_TRY_WAIT_MS", "500")
}

func TestWaitNetplanTryAppliedSlowStamp(t *testing.T) {
	enableNetplanWaitTest(t)
	root := t.TempDir()
	ready := filepath.Join(root, "netplan-try.ready")
	t.Setenv("AMASTAN_NETPLAN_TRY_READY", ready)
	done := make(chan struct{})
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = os.WriteFile(ready, []byte("1\n"), 0o644)
		close(done)
	}()
	start := time.Now()
	if err := WaitNetplanTryApplied("enp1s0", "192.168.122.39"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("returned too fast: %v", d)
	}
	<-done
}

func TestWaitNetplanTryAppliedNeverApplies(t *testing.T) {
	enableNetplanWaitTest(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_NETPLAN_TRY_READY", filepath.Join(root, "missing.ready"))
	err := WaitNetplanTryApplied("enp1s0", "192.168.122.39")
	if err == nil {
		t.Fatal("expected timeout")
	}
	if !strings.Contains(err.Error(), "timed out waiting for management address 192.168.122.39 on enp1s0") {
		t.Fatalf("unexpected: %v", err)
	}
}
