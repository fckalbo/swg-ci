package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func busyTestRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_UPDATE_ROOT", filepath.Join(root, "var/lib/amastan/update"))
	return root
}

// grok review P2: an update that has not taken the update lock yet (verify, pre-checks) holds
// the intent lock; the agent's busy check reports it, so no upload, check, install or rollback
// starts beside it. The intent lock path is /run/amastan/update-intent.lock under the live root.
func TestUpdateBusySeesAnUpdateHoldingTheIntent(t *testing.T) {
	root := busyTestRoot(t)
	dir := filepath.Join(root, "run/amastan")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "update-intent.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		t.Fatal(err)
	}
	busy, err := updateBusy()
	if err != nil || !busy {
		t.Fatalf("an update holding the intent lock: busy=%v err=%v, want busy", busy, err)
	}
}

// An intent lock that cannot be checked (its directory is a link) is an error, never "not busy".
func TestUpdateBusyFailsClosedWhenTheIntentCannotBeChecked(t *testing.T) {
	root := busyTestRoot(t)
	if err := os.MkdirAll(filepath.Join(root, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "run/amastan")); err != nil {
		t.Fatal(err)
	}
	if busy, err := updateBusy(); err == nil {
		t.Fatalf("intent lock behind a link: busy=%v err=nil, want an error", busy)
	}
}
