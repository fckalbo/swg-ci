package diskencrypt

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/blockdev"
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
  "-ndo TYPE /dev/sda1") echo part;;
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
	// Real util-linux 2.39: no PKNAME for a dm node named alone; the PV comes from sysfs slaves.
	writeProbeBin(t, bin, "lsblk", `case "$*" in
  "-ndo TYPE /dev/mapper/vg0-root") echo lvm;;
  "-ndo KNAME /dev/mapper/vg0-root") echo dm-1;;
  "-ndo PKNAME /dev/mapper/vg0-root") echo;;
  "-ndo TYPE /dev/sda2") echo part;;
  *) exit 1;;
esac`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	sys := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sys, "dm-1", "slaves", "sda2"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := blockdev.SysClassBlock
	blockdev.SysClassBlock = sys
	t.Cleanup(func() { blockdev.SysClassBlock = old })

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
  "-ndo TYPE /dev/sda1") printf '\n';;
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
