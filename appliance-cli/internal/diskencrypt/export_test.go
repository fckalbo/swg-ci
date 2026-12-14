package diskencrypt_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// InstallDisposableMarker creates a root-owned marker file in tmpDir/etc/amastan for tests.
func InstallDisposableMarker(t *testing.T, tmpDir string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required for disposable marker")
	}
	dir := filepath.Join(tmpDir, "etc", "amastan")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(path)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
}
