// Package blockdev answers block-device questions the way util-linux 2.39 (Ubuntu 24.04) really behaves.
//
// Measured on a built appliance (proof33, LVM inside LUKS: vda3 -> cryptroot (dm-0) -> vg0-root (dm-1)):
//   - `lsblk -ndo PKNAME /dev/mapper/vg0-root` prints nothing: lsblk gives no parent for a device-mapper
//     node named alone on its command line (with or without -d);
//   - without -d, `lsblk -no TYPE /dev/dm-0` prints the device AND every descendant (crypt, lvm x8).
//
// The W4-HW-d walks assumed otherwise and failed on every built appliance (Setup: "cannot detect LUKS
// device"). Here every lsblk question is one row (-nd) and parents come from sysfs: a device-mapper
// node's single entry under slaves/, a partition's parent disk directory.
package blockdev

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SysClassBlock is /sys/class/block. Tests point it at a fake tree; production never changes it.
var SysClassBlock = "/sys/class/block"

func oneLine(out string) (string, bool) {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	if len(lines) != 1 {
		return "", false
	}
	return lines[0], true
}

// Column returns one lsblk column for dev itself (never its descendants).
func Column(col, dev string) (string, error) {
	out, err := exec.Command("lsblk", "-ndo", col, dev).Output()
	if err != nil {
		return "", fmt.Errorf("lsblk -ndo %s %s: %w", col, dev, err)
	}
	v, ok := oneLine(string(out))
	if !ok {
		return "", fmt.Errorf("lsblk -ndo %s %s: want exactly one value, got %q", col, dev, strings.TrimSpace(string(out)))
	}
	return v, nil
}

// Type is the device's own TYPE (disk, part, crypt, lvm, ...).
func Type(dev string) (string, error) { return Column("TYPE", dev) }

// Name is the device's own NAME (the mapper name for device-mapper nodes).
func Name(dev string) (string, error) { return Column("NAME", dev) }

// ValidName reports whether name is safe to use as /dev/<name>: one or more of [A-Za-z0-9._:-], and not
// "." or "..". Kernel block names (vda3, dm-0, nvme0n1p2, sr0, loop0) all fit; anything else from sysfs or
// lsblk (a slash, a space, shell or glob characters, a newline, non-ASCII) is refused, never used.
func ValidName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

// Parent is the kernel name of the device dev sits on: a device-mapper node's single slave, or a
// partition's disk. Refuses when there is none or more than one, or when a name fails ValidName.
func Parent(dev string) (string, error) {
	kn, err := Column("KNAME", dev)
	if err != nil {
		return "", err
	}
	if !ValidName(kn) {
		return "", fmt.Errorf("bad kernel name %q for %s", kn, dev)
	}
	sys := filepath.Join(SysClassBlock, kn)
	if _, err := os.Stat(sys); err != nil {
		return "", fmt.Errorf("sysfs %s: %w", sys, err)
	}
	if ents, err := os.ReadDir(filepath.Join(sys, "slaves")); err == nil && len(ents) > 0 {
		if len(ents) != 1 {
			return "", fmt.Errorf("%s (%s) sits on %d devices, want one", dev, kn, len(ents))
		}
		name := ents[0].Name()
		if !ValidName(name) {
			return "", fmt.Errorf("%s (%s) sits on a device with a bad kernel name %q", dev, kn, name)
		}
		return name, nil
	}
	if _, err := os.Stat(filepath.Join(sys, "partition")); err == nil {
		real, err := filepath.EvalSymlinks(sys)
		if err != nil {
			return "", fmt.Errorf("sysfs %s: %w", sys, err)
		}
		disk := filepath.Base(filepath.Dir(real))
		if !ValidName(disk) {
			return "", fmt.Errorf("%s (%s) is a partition of a disk with a bad kernel name %q", dev, kn, disk)
		}
		return disk, nil
	}
	return "", fmt.Errorf("no parent for %s (%s)", dev, kn)
}
