package diskencrypt

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// W4-HW-d r6 P2: non-/dev/ findmnt SOURCE (overlay, tmpfs, nfs, …) is a probe error.
func TestRootSourceDeviceNonBlockSourceProbeError(t *testing.T) {
	bin := t.TempDir()
	writeProbeBin(t, bin, "findmnt", `echo overlay`)
	writeProbeBin(t, bin, "lsblk", `echo crypt`) // must not be consulted as success
	writeProbeBin(t, bin, "cryptsetup", `echo "  device:  /dev/vda3"; exit 0`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	got, err := RootSourceDevice()
	if err == nil {
		t.Fatalf("non-/dev/ SOURCE must be probe error, got device %q", got)
	}
	if errors.Is(err, ErrRootNotEncrypted) {
		t.Fatalf("overlay must not be reported as not-encrypted: %v", err)
	}
	if got != "" {
		t.Fatalf("probe error must not return a device path, got %q", got)
	}
	if !strings.Contains(err.Error(), "overlay") && !strings.Contains(err.Error(), "block") {
		t.Fatalf("error should cite non-block source, got %v", err)
	}
}

// W4-HW-d r6 P3: multi-line lsblk TYPE is a probe error (not head -n1 / full-blob match).
func TestRootSourceDeviceMultiLineTypeProbeError(t *testing.T) {
	bin := t.TempDir()
	writeProbeBin(t, bin, "findmnt", `echo /dev/sda1`)
	writeProbeBin(t, bin, "lsblk", `case "$*" in
  "-ndo TYPE /dev/sda1") printf 'part\ncrypt\n';;
  *) exit 1;;
esac`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	got, err := RootSourceDevice()
	if err == nil {
		t.Fatalf("multi-line TYPE must fail closed, got device %q", got)
	}
	if errors.Is(err, ErrRootNotEncrypted) {
		t.Fatalf("multi-line TYPE must not be not-encrypted: %v", err)
	}
	if !strings.Contains(err.Error(), "want exactly one value") {
		t.Fatalf("multi-line TYPE must fail on the one-row rule, got %v", err)
	}
}

// W4-HW-d r6 P3: odd/unknown single TYPE line is a probe error.
func TestRootSourceDeviceOddTypeProbeError(t *testing.T) {
	bin := t.TempDir()
	writeProbeBin(t, bin, "findmnt", `echo /dev/mapper/weird`)
	writeProbeBin(t, bin, "lsblk", `case "$*" in
  "-ndo TYPE /dev/mapper/weird") echo loop;;
  *) exit 0;;
esac`)
	writeProbeBin(t, bin, "cryptsetup", `echo "  device:  /dev/vda3"; exit 0`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	got, err := RootSourceDevice()
	if err == nil {
		t.Fatalf("odd TYPE must fail closed, got device %q", got)
	}
	if errors.Is(err, ErrRootNotEncrypted) {
		t.Fatalf("odd TYPE must not be not-encrypted: %v", err)
	}
	if !strings.Contains(err.Error(), `unknown type "loop"`) {
		t.Fatalf("odd TYPE must fail as an unknown type, got %v", err)
	}
}
