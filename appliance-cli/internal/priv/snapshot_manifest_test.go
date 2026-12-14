package priv

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestSnapshotRestoreUnderscorePath(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_APPLY_STATEDIR", filepath.Join(root, "run", "amastan"))

	logical := "/etc/netplan/99_amastan.yaml"
	target := PathInRoot(logical)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := []byte("network:\n  version: 2\n")
	if err := os.WriteFile(target, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SnapshotFileManifested(logical); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("corrupt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RestoreSnapshotManifested(logical); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(orig) {
		t.Fatalf("got %q", got)
	}
}
