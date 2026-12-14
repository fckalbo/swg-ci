package setup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestMarkDiskEncryptionRequiredViaPrivInProcess(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_IN_PROCESS", "1")
	if err := markDiskEncryptionRequired(); err != nil {
		if os.Geteuid() != 0 {
			t.Skipf("root required to create %s: %v", diskencrypt.DiskEncryptionRequiredMarker, err)
		}
		t.Fatal(err)
	}
	if _, err := os.Stat(diskencrypt.DiskEncryptionRequiredMarker); err != nil {
		if os.Geteuid() != 0 {
			t.Skip("root required to verify encryption-required marker")
		}
		t.Fatal(err)
	}
	_ = os.Remove(diskencrypt.DiskEncryptionRequiredMarker)
}
