package diskencrypt

import (
	"path/filepath"
	"testing"
)

func TestDiskEncryptRootIgnoredWithoutDisposableMarker(t *testing.T) {
	ClearDisposableMarkerOverrideForTest()
	t.Setenv("AMASTAN_DISK_ENCRYPT_ROOT", filepath.Join(t.TempDir(), "fake-root"))
	if v := SelftestRootOverride(); v != "" {
		t.Fatalf("want empty override without marker, got %q", v)
	}
}
