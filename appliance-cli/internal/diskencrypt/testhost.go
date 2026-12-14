package diskencrypt

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// DisposableVMMarker enables test overrides when valid (CI/lab disposable hosts only).
const DisposableVMMarker = "/etc/amastan/disposable-vm-test"

// DiskEncryptionRequiredMarker means an unencrypted root must fail self-test (G2 image + setup begin).
const DiskEncryptionRequiredMarker = "/etc/amastan/disk-encryption-required"

var (
	markerTestMu             sync.RWMutex
	testMarkerOverride       string
	relaxMarkerChecksForTest bool
)

// SetDisposableMarkerPathForTest points marker validation at a temp file (unit tests only).
func SetDisposableMarkerPathForTest(path string) {
	markerTestMu.Lock()
	defer markerTestMu.Unlock()
	testMarkerOverride = path
	relaxMarkerChecksForTest = true
}

// ClearDisposableMarkerOverrideForTest resets marker override (call from test cleanup).
func ClearDisposableMarkerOverrideForTest() {
	markerTestMu.Lock()
	defer markerTestMu.Unlock()
	testMarkerOverride = ""
	relaxMarkerChecksForTest = false
}

func readMarkerOverride() (path string, relax bool) {
	markerTestMu.RLock()
	defer markerTestMu.RUnlock()
	return testMarkerOverride, relaxMarkerChecksForTest
}

func disposableMarkerPath() string {
	if p, _ := readMarkerOverride(); p != "" {
		return p
	}
	return DisposableVMMarker
}

// DisposableMarkerValid reports whether test overrides may be honoured (fixed path, root-owned file, not symlink).
func DisposableMarkerValid() bool {
	if HostIsLabAppliance() {
		return false
	}
	fi, err := os.Lstat(disposableMarkerPath())
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if !fi.Mode().IsRegular() {
		return false
	}
	_, relax := readMarkerOverride()
	if !relax {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return false
		}
	}
	perm := fi.Mode().Perm()
	if perm&0o022 != 0 {
		return false
	}
	if perm&0o777 > 0o644 {
		return false
	}
	return true
}

// TestOverridesActive reports whether test-only env vars may be honoured.
func TestOverridesActive() bool {
	return DisposableMarkerValid()
}

// MarkDiskEncryptionRequired creates the product marker on production hosts (via amastan-priv).
func MarkDiskEncryptionRequired() error {
	if err := os.MkdirAll(filepath.Dir(DiskEncryptionRequiredMarker), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(DiskEncryptionRequiredMarker, os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	return f.Close()
}
