package selftest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W4-HW-d r6: ST-19 treats probe unknown as Fail (same three states as status).
func TestDiskEncryptionST19OverlaySourceFailsUnknown(t *testing.T) {
	if _, err := os.Stat("/var/lib/amastan/disk-encryption.json"); err == nil {
		t.Skip("live disk-encryption state present")
	}
	bin := t.TempDir()
	writeST19Bin(t, bin, "findmnt", `echo overlay`)
	writeST19Bin(t, bin, "lsblk", `echo part`)
	writeST19Bin(t, bin, "cryptsetup", `exit 1`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("AMASTAN_DISK_ENCRYPTION_REQUIRED", "")

	c := (&Runner{}).DiskEncryption()
	if c.Status != Fail {
		t.Fatalf("overlay/non-block SOURCE must Fail ST-19 (unknown), got %+v", c)
	}
	if strings.Contains(strings.ToLower(c.Detail), "off") {
		t.Fatalf("unknown must not look like off: %+v", c)
	}
}

// W4-HW-d r6 P4: Skip wording uses "not encrypted", not "off".
func TestDiskEncryptionST19SkipSaysNotEncrypted(t *testing.T) {
	root := t.TempDir()
	// Ensure required marker absent under test root.
	_ = os.Remove(filepath.Join(root, "etc", "amastan", "disk-encryption-required"))
	c := (&Runner{DiskEncryptRoot: root}).DiskEncryption()
	if c.Status != Skip {
		t.Fatalf("unset encryption must Skip, got %+v", c)
	}
	if strings.Contains(c.Detail, "off") {
		t.Fatalf("Skip detail must not say off: %+v", c)
	}
	if !strings.Contains(c.Detail, "not encrypted") && !strings.Contains(c.Detail, "not configured") {
		t.Fatalf("Skip detail should say not encrypted / not configured, got %+v", c)
	}
}
