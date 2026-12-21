//go:build !windows && !linux

package ca

import (
	"os"
	"testing"
)

// W7-LINUX R2: off Windows and Linux (macOS and the rest) nothing takes a CA back out of a trust
// store. Uninstall returned nil as if it had. Runs here under GOOS=js (node); on macOS it is the
// same file.
func TestOtherOSUninstallSaysItCannot(t *testing.T) {
	raw, err := os.ReadFile(writeTestCA(t, t.TempDir(), ApplianceCACN))
	if err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(raw); err == nil {
		t.Fatal("nothing was removed: Uninstall must return an error")
	}
}
