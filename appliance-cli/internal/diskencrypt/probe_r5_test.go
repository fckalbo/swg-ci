package diskencrypt

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeProbeBin(t *testing.T, bin, name, body string) {
	t.Helper()
	p := filepath.Join(bin, name)
	if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// W4-HW-d r5: successful TYPE=part probe is "not encrypted", not a LUKS device path.
func TestRootSourceDevicePlainPartitionNotEncrypted(t *testing.T) {
	bin := t.TempDir()
	writeProbeBin(t, bin, "findmnt", `echo /dev/sda1`)
	writeProbeBin(t, bin, "lsblk", `case "$*" in
  "-no TYPE /dev/sda1") echo part;;
  *) exit 1;;
esac`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	got, err := RootSourceDevice()
	if !errors.Is(err, ErrRootNotEncrypted) {
		t.Fatalf("plain partition must be ErrRootNotEncrypted, got device=%q err=%v", got, err)
	}
	if got != "" {
		t.Fatalf("not-encrypted probe must not return a device path, got %q", got)
	}
}

// W4-HW-d r5: LVM on a plain (non-LUKS) PV is still "not encrypted".
func TestRootSourceDeviceLVMWithoutCryptNotEncrypted(t *testing.T) {
	bin := t.TempDir()
	writeProbeBin(t, bin, "findmnt", `echo /dev/mapper/vg0-root`)
	writeProbeBin(t, bin, "lsblk", `case "$*" in
  "-no TYPE /dev/mapper/vg0-root") echo lvm;;
  "-ndo PKNAME /dev/mapper/vg0-root") echo sda2;;
  "-no TYPE /dev/sda2") echo part;;
  *) exit 1;;
esac`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	got, err := RootSourceDevice()
	if !errors.Is(err, ErrRootNotEncrypted) {
		t.Fatalf("LVM without crypt must be ErrRootNotEncrypted, got device=%q err=%v", got, err)
	}
	if got != "" {
		t.Fatalf("not-encrypted probe must not return a device path, got %q", got)
	}
}

// W4-HW-d r5: lsblk TYPE failure is a probe error (fail closed), not "not encrypted".
func TestRootSourceDeviceProbeErrorWhenLsblkFails(t *testing.T) {
	bin := t.TempDir()
	writeProbeBin(t, bin, "findmnt", `echo /dev/sda1`)
	writeProbeBin(t, bin, "lsblk", `exit 1`)
	t.Setenv("PATH", bin) // no system lsblk fallback

	got, err := RootSourceDevice()
	if err == nil {
		t.Fatalf("lsblk failure must fail closed, got device %q", got)
	}
	if errors.Is(err, ErrRootNotEncrypted) {
		t.Fatalf("lsblk probe error must not be reported as not-encrypted: %v", err)
	}
}

// W4-HW-d r5: empty TYPE is ambiguous — fail closed, not "not encrypted".
func TestRootSourceDeviceEmptyTypeFailClosed(t *testing.T) {
	bin := t.TempDir()
	writeProbeBin(t, bin, "findmnt", `echo /dev/sda1`)
	writeProbeBin(t, bin, "lsblk", `case "$*" in
  "-no TYPE /dev/sda1") printf '\n';;
  *) exit 1;;
esac`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	got, err := RootSourceDevice()
	if err == nil {
		t.Fatalf("empty TYPE must fail closed, got device %q", got)
	}
	if errors.Is(err, ErrRootNotEncrypted) {
		t.Fatalf("empty TYPE must not be reported as not-encrypted: %v", err)
	}
}
