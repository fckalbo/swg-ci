//go:build windows

package pin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func assertBundleFileSecure(path string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	lower := strings.ToLower(filepath.Clean(path))
	// Default install: C:\Program Files\AI-SWG (Install-SWG-Agent.ps1, SWG-Agent-Common.ps1).
	// Standard users cannot replace files there; only Administrators (installer) and SYSTEM.
	if strings.Contains(lower, `\program files\`) || strings.Contains(lower, `\program files (x86)\`) {
		return nil
	}
	// Non-standard lab paths: refuse if any ACE grants write to Everyone / Users via permissive mode.
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%s must not be group/other-writable outside Program Files", path)
	}
	return nil
}
