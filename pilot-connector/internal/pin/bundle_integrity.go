package pin

import (
	"fmt"
	"path/filepath"
	"strings"
)

// AssertBundleFilesSecure refuses a pin taken from bundle files that are writable by non-admins.
// Install-SWG-Agent.ps1 requires Administrator and copies into Program Files (default ACL: only
// Administrators and SYSTEM modify files). This is a best-effort guard for lab/non-standard paths.
func AssertBundleFilesSecure(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return fmt.Errorf("no bundle directory")
	}
	for _, name := range []string{BundleCAFile, BundleBoxKeyFile} {
		path := filepath.Join(dir, name)
		if err := assertBundleFileSecure(path); err != nil {
			return err
		}
	}
	return nil
}
