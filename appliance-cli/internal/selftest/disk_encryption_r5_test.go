package selftest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeST19Bin(t *testing.T, bin, name, body string) {
	t.Helper()
	p := filepath.Join(bin, name)
	if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// W4-HW-d r5: successful "not encrypted" probe keeps prior ST-19 Skip behaviour.
func TestDiskEncryptionST19PlainPartitionSkips(t *testing.T) {
	if _, err := os.Stat("/var/lib/amastan/disk-encryption.json"); err == nil {
		t.Skip("live disk-encryption state present")
	}
	bin := t.TempDir()
	writeST19Bin(t, bin, "findmnt", `echo /dev/sda1`)
	writeST19Bin(t, bin, "lsblk", `case "$*" in
  "-ndo TYPE /dev/sda1") echo part;;
  *) exit 1;;
esac`)
	writeST19Bin(t, bin, "cryptsetup", `exit 1`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("AMASTAN_DISK_ENCRYPTION_REQUIRED", "")

	c := (&Runner{}).DiskEncryption()
	if c.Status != Skip {
		t.Fatalf("plain-partition host must Skip ST-19 (prior behaviour), got %+v", c)
	}
	if strings.Contains(c.Detail, "cannot resolve") {
		t.Fatalf("not-encrypted must not look like a probe failure: %+v", c)
	}
}

// W4-HW-d r5: probe error fail-closed — ST-19 Fail, not Skip.
func TestDiskEncryptionST19ProbeErrorFails(t *testing.T) {
	if _, err := os.Stat("/var/lib/amastan/disk-encryption.json"); err == nil {
		t.Skip("live disk-encryption state present")
	}
	bin := t.TempDir()
	writeST19Bin(t, bin, "findmnt", `echo /dev/sda1`)
	writeST19Bin(t, bin, "lsblk", `exit 1`)
	t.Setenv("PATH", bin) // no system lsblk
	t.Setenv("AMASTAN_DISK_ENCRYPTION_REQUIRED", "")

	c := (&Runner{}).DiskEncryption()
	if c.Status != Fail {
		t.Fatalf("lsblk probe error must Fail ST-19, got %+v", c)
	}
	if !strings.Contains(c.Detail, "cannot resolve root device") {
		t.Fatalf("probe error detail want cannot resolve, got %+v", c)
	}
}
