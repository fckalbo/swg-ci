//go:build !windows && !linux

package pin

import (
	"fmt"
	"os"
)

func assertBundleFileSecure(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	// Refuse group/other writable bundle files (owner write from admin install is fine).
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or other", path)
	}
	return nil
}
