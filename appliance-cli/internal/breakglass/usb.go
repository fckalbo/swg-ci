package breakglass

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// USB install: the customer copies <name>.json and <name>.sig from support to
// the top folder of a USB stick, plugs it in and picks "Install from USB" on
// the console. The stick is mounted read-only (nosuid, nodev, noexec), the two
// files are copied, and the stick is unmounted before the bundle is checked.

const (
	binLsblk  = "/usr/bin/lsblk"
	binMount  = "/usr/bin/mount"
	binUmount = "/usr/bin/umount"
	usbMount  = "/run/amastan/breakglass-usb"
)

// Errors shown to the customer on the console.
var (
	ErrNoUSB        = errors.New("no USB stick found: plug in the stick with the support bundle")
	ErrManyUSB      = errors.New("more than one USB stick found: leave only the one with the support bundle")
	ErrNoUSBBundle  = errors.New("no support bundle on the USB stick: copy the .json and .sig files from support to its top folder")
	ErrManyUSBFiles = errors.New("more than one support bundle on the USB stick: keep only the one support sent")
)

// usbFilesystems are the file systems a support stick may use.
var usbFilesystems = map[string]bool{"vfat": true, "exfat": true, "ext4": true, "ext3": true, "ext2": true}

// USBDevice is a removable partition (or unpartitioned stick) with a file system.
type USBDevice struct {
	Path   string
	FSType string
}

type lsblkDev struct {
	Name     string     `json:"name"`
	Type     string     `json:"type"`
	FSType   *string    `json:"fstype"`
	RM       any        `json:"rm"`
	Tran     *string    `json:"tran"`
	Mount    *string    `json:"mountpoint"`
	Children []lsblkDev `json:"children"`
}

func lsblkBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x == "1" || x == "true"
	case float64:
		return x == 1
	}
	return false
}

// mounted reports whether d or anything below it is mounted (the system disk).
func (d lsblkDev) mounted() bool {
	if d.Mount != nil && *d.Mount != "" {
		return true
	}
	for _, c := range d.Children {
		if c.mounted() {
			return true
		}
	}
	return false
}

// parseLsblk picks file systems on removable or USB-attached disks. A disk with
// anything mounted is never a candidate: that is the system disk (/boot, EFI).
func parseLsblk(out []byte) ([]USBDevice, error) {
	var doc struct {
		Blockdevices []lsblkDev `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	var devs []USBDevice
	var walk func(d lsblkDev, removable bool)
	walk = func(d lsblkDev, removable bool) {
		removable = removable || lsblkBool(d.RM) || (d.Tran != nil && *d.Tran == "usb")
		if removable && d.FSType != nil && usbFilesystems[*d.FSType] && (d.Type == "part" || d.Type == "disk") {
			devs = append(devs, USBDevice{Path: d.Name, FSType: *d.FSType})
		}
		for _, c := range d.Children {
			walk(c, removable)
		}
	}
	for _, d := range doc.Blockdevices {
		if d.Type != "disk" || d.mounted() {
			continue
		}
		walk(d, false)
	}
	return devs, nil
}

// Hooks (tests replace them; production runs fixed binaries).
var (
	listUSBDevices = func() ([]USBDevice, error) {
		out, err := execFixed(binLsblk, "-J", "-p", "-o", "NAME,TYPE,FSTYPE,RM,TRAN,MOUNTPOINT").Output()
		if err != nil {
			return nil, fmt.Errorf("lsblk: %w", err)
		}
		return parseLsblk(out)
	}
	mountUSB = func(dev USBDevice, dir string) error {
		opts := "ro,nosuid,nodev,noexec"
		if strings.HasPrefix(dev.FSType, "ext") {
			opts += ",noload" // never replay a journal from a stick
		}
		out, err := execFixed(binMount, "-t", dev.FSType, "-o", opts, dev.Path, dir).CombinedOutput()
		if err != nil {
			return fmt.Errorf("mount %s: %v: %s", dev.Path, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	unmountUSB = func(dir string) error {
		return execFixed(binUmount, dir).Run()
	}
	usbMountDir = func() string { return usbMount }
)

// findBundleOnDir returns the single <name>.json with a sibling <name>.sig in
// the top folder of dir (regular files only; symlinks are ignored).
func findBundleOnDir(dir string) (jsonPath string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var found []string
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		base := name[:len(name)-len(".json")]
		sig := filepath.Join(dir, base+".sig")
		if fi, err := os.Lstat(sig); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		found = append(found, filepath.Join(dir, name))
	}
	sort.Strings(found)
	switch len(found) {
	case 0:
		return "", ErrNoUSBBundle
	case 1:
		return found[0], nil
	default:
		return "", ErrManyUSBFiles
	}
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxBundleFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBundleFileBytes {
		return nil, ErrBundleTooLarge
	}
	return b, nil
}

// InstallFromUSB finds the one support stick, copies the bundle off it,
// unmounts it and installs the bundle.
func InstallFromUSB(now time.Time) error {
	devs, err := listUSBDevices()
	if err != nil {
		return err
	}
	switch len(devs) {
	case 0:
		return ErrNoUSB
	case 1:
	default:
		return ErrManyUSB
	}
	dir := usbMountDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := mountUSB(devs[0], dir); err != nil {
		return err
	}
	bundleJSON, sig, ferr := func() ([]byte, []byte, error) {
		defer func() { _ = unmountUSB(dir) }()
		jsonPath, err := findBundleOnDir(dir)
		if err != nil {
			return nil, nil, err
		}
		j, err := readBounded(jsonPath)
		if err != nil {
			return nil, nil, err
		}
		s, err := readBounded(SigPathForBundle(jsonPath))
		if err != nil {
			return nil, nil, err
		}
		return j, s, nil
	}()
	_ = os.Remove(dir)
	if ferr != nil {
		return ferr
	}
	_ = AuditAppend("install-from-usb")
	return InstallBundleData(bundleJSON, sig, now)
}
