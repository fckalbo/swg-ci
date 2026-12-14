package setup

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

var (
	procMountsPath    = "/proc/mounts"
	sysBlockRoot      = "/sys/block"
	sysClassBlockRoot = "/sys/class/block"
)

// SetHardwareRootsForTest overrides mount and sysfs paths (tests only). The
// /sys/class/block root becomes <dir of block>/class-block.
func SetHardwareRootsForTest(mounts, block string) {
	procMountsPath = mounts
	sysBlockRoot = block
	sysClassBlockRoot = filepath.Join(filepath.Dir(block), "class-block")
}

// ResetHardwareRootsForTest restores default paths.
func ResetHardwareRootsForTest() {
	procMountsPath = "/proc/mounts"
	sysBlockRoot = "/sys/block"
	sysClassBlockRoot = "/sys/class/block"
}

// rootFSAllowanceGiB is what the image layout takes from the disk before the
// root filesystem (packaging/image/http/user-data: EFI 512M + /boot 2G + LUKS
// header + ext4 metadata). Used only when the disk itself cannot be resolved.
const rootFSAllowanceGiB = 4

// DiskCapacity reports the size of the disk that holds / (pack minimums in the
// product sheet are disk sizes) and whether it was resolved.
type DiskCapacity struct {
	RootGiB     int
	RootKnown   bool
	DataRootGiB int
}

func detectDiskCapacity() DiskCapacity {
	var out DiskCapacity
	out.RootGiB, out.RootKnown = rootDiskGiBFromSysfs()
	if !out.RootKnown {
		// The disk could not be resolved through sysfs: use the root filesystem
		// size plus what the image layout puts in front of it, so a disk of
		// exactly the minimum size is not refused.
		if g, ok := statfsGiB("/"); ok && g > 0 {
			out.RootGiB = g + rootFSAllowanceGiB
			out.RootKnown = true
		}
	}
	if g, ok := statfsTotalGiB("/var/lib/docker"); ok && g > 0 {
		out.DataRootGiB = g
	}
	return out
}

// statfsGiB is statfsTotalGiB; tests replace it.
var statfsGiB = statfsTotalGiB

func statfsTotalGiB(path string) (int, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, false
	}
	bytes := st.Blocks * uint64(st.Bsize)
	if bytes == 0 {
		return 0, false
	}
	gib := int((bytes + (1 << 30) - 1) / (1 << 30))
	return gib, true
}

func rootMountDevice() (string, error) {
	f, err := os.Open(procMountsPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[1] != "/" {
			continue
		}
		dev := fields[0]
		if dev == "" || !strings.HasPrefix(dev, "/dev/") {
			return "", fmt.Errorf("root mount device unknown")
		}
		return dev, nil
	}
	return "", fmt.Errorf("root mount not found")
}

func blockDeviceSizeGiB(devPath string) (int, bool) {
	if disk, ok := wholeDiskName(devPath); ok {
		return blockDeviceSizeGiBByName(disk)
	}
	name := resolveBlockName(devPath)
	if name == "" {
		return 0, false
	}
	return blockDeviceSizeGiBByName(name)
}

// wholeDiskName follows the root device down to the disk it lives on:
// /dev/mapper/cryptroot → dm-0 (dm/name) → slave vda3 → partition of vda.
func wholeDiskName(devPath string) (string, bool) {
	name := devNodeName(devPath)
	if name == "" {
		return "", false
	}
	for depth := 0; depth < 8; depth++ {
		if ents, err := os.ReadDir(filepath.Join(sysBlockRoot, name, "slaves")); err == nil && len(ents) > 0 {
			name = ents[0].Name() // crypt or LVM: go to the device underneath
			continue
		}
		if _, err := os.Stat(filepath.Join(sysClassBlockRoot, name, "partition")); err == nil {
			real, err := filepath.EvalSymlinks(filepath.Join(sysClassBlockRoot, name))
			if err != nil {
				return "", false
			}
			name = filepath.Base(filepath.Dir(real)) // .../vda/vda3 → vda
			continue
		}
		if _, err := os.Stat(filepath.Join(sysBlockRoot, name, "size")); err == nil && !strings.HasPrefix(name, "dm-") {
			return name, true
		}
		return "", false
	}
	return "", false
}

// devNodeName maps a /dev path to its kernel block name; /dev/mapper/NAME is
// looked up through /sys/block/dm-*/dm/name.
func devNodeName(devPath string) string {
	devPath = strings.TrimSpace(devPath)
	if rest, ok := strings.CutPrefix(devPath, "/dev/mapper/"); ok {
		dms, _ := filepath.Glob(filepath.Join(sysBlockRoot, "dm-*"))
		for _, dm := range dms {
			if b, err := os.ReadFile(filepath.Join(dm, "dm", "name")); err == nil && strings.TrimSpace(string(b)) == rest {
				return filepath.Base(dm)
			}
		}
		if target, err := filepath.EvalSymlinks(devPath); err == nil {
			return filepath.Base(target)
		}
		return ""
	}
	return filepath.Base(devPath)
}

func blockDeviceSizeGiBByName(name string) (int, bool) {
	sizePath := filepath.Join(sysBlockRoot, name, "size")
	data, err := os.ReadFile(sizePath)
	if err != nil {
		return 0, false
	}
	sectors, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || sectors == 0 {
		return 0, false
	}
	gib := int(sectors * 512 / (1024 * 1024 * 1024))
	if gib < 1 {
		gib = 1
	}
	return gib, true
}

func resolveBlockName(devPath string) string {
	base := filepath.Base(strings.TrimSpace(devPath))
	if base == "" {
		return ""
	}
	if strings.HasPrefix(base, "mapper/") {
		base = strings.TrimPrefix(base, "mapper/")
	}
	if strings.HasPrefix(base, "dm-") || strings.HasPrefix(devPath, "/dev/dm-") {
		if slave := resolveDMSlave(base); slave != "" {
			if parent := blockParentName(slave); parent != "" {
				return parent
			}
			if _, ok := blockDeviceSizeGiBByName(slave); ok {
				return slave
			}
			return slave
		}
	}
	sysName := filepath.Join(sysBlockRoot, base)
	if st, err := os.Stat(sysName); err == nil && st.IsDir() {
		if g, ok := blockDeviceSizeGiBByName(base); ok && g > 0 {
			return base
		}
	}
	if parent := blockParentName(base); parent != "" {
		return parent
	}
	return partitionBaseName(base)
}

func resolveDMSlave(dm string) string {
	slavesDir := filepath.Join(sysBlockRoot, dm, "slaves")
	ents, err := os.ReadDir(slavesDir)
	if err != nil || len(ents) == 0 {
		return dm
	}
	slave := ents[0].Name()
	if parent := blockParentName(slave); parent != "" {
		return parent
	}
	return slave
}

func blockParentName(name string) string {
	link := filepath.Join(sysClassBlockRoot, name)
	parent, err := os.Readlink(link + "/..")
	if err != nil {
		return ""
	}
	parent = filepath.Base(parent)
	if parent == "" || parent == "." || parent == "block" {
		return ""
	}
	if _, err := os.Stat(filepath.Join(sysBlockRoot, parent)); err == nil {
		return parent
	}
	return parent
}

func partitionBaseName(name string) string {
	// nvme0n1p2 → nvme0n1; sda2 → sda; mmcblk0p2 → mmcblk0
	if strings.Contains(name, "p") && strings.HasPrefix(name, "mmcblk") {
		if i := strings.LastIndex(name, "p"); i > len("mmcblk") {
			return name[:i]
		}
	}
	if strings.Contains(name, "p") && strings.Contains(name, "nvme") {
		if i := strings.LastIndex(name, "p"); i > 0 {
			cand := name[:i]
			if _, err := os.Stat(filepath.Join(sysBlockRoot, cand)); err == nil {
				return cand
			}
		}
	}
	for len(name) > 0 {
		r := name[len(name)-1]
		if r >= '0' && r <= '9' {
			name = name[:len(name)-1]
			continue
		}
		break
	}
	if _, err := os.Stat(filepath.Join(sysBlockRoot, name)); err == nil {
		return name
	}
	return name
}

func rootDiskGiBFromSysfs() (int, bool) {
	dev, err := rootMountDevice()
	if err != nil {
		return 0, false
	}
	return blockDeviceSizeGiB(dev)
}
