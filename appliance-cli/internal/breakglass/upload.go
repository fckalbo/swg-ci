package breakglass

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// MaxBundleFileBytes bounds what install reads from a USB stick or an upload.
// A real bundle is well under 2 KiB; the signature file is 89 bytes.
const MaxBundleFileBytes = 64 << 10

// ErrBundleTooLarge is returned when a bundle or signature file is oversized.
var ErrBundleTooLarge = errors.New("bundle file too large")

// InstallBundleData installs a bundle given as bytes (Admin UI upload, USB copy).
// It copies both files into the state directory first, so the install never
// reads from removable media or a client-controlled path.
func InstallBundleData(bundleJSON, sig []byte, now time.Time) error {
	if len(bundleJSON) == 0 || len(sig) == 0 {
		AuditRefused(RefuseMissingField)
		return RefuseMissingField
	}
	if len(bundleJSON) > MaxBundleFileBytes || len(sig) > MaxBundleFileBytes {
		AuditRefused(RefuseMissingField)
		return ErrBundleTooLarge
	}
	dir := filepath.Join(ResolveStateDir(), "incoming")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	jsonPath := filepath.Join(dir, "bundle.json")
	defer os.Remove(jsonPath)
	defer os.Remove(SigPathForBundle(jsonPath))
	if err := os.WriteFile(jsonPath, bundleJSON, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(SigPathForBundle(jsonPath), sig, 0o600); err != nil {
		return err
	}
	return InstallBundle(jsonPath, now)
}
