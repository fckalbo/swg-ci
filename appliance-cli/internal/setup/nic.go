package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// NICInfo is one link-layer interface discovered from sysfs.
type NICInfo struct {
	Name  string
	MAC   string
	Up    bool
	Speed string // e.g. "1000Mb/s" or ""
}

var nicSysRoot = "/sys/class/net"

// SetNICSysRootForTest overrides sysfs root (tests only).
func SetNICSysRootForTest(root string) {
	nicSysRoot = root
}

// ResetNICSysRootForTest restores the default sysfs root.
func ResetNICSysRootForTest() {
	nicSysRoot = "/sys/class/net"
}

func isVirtualIface(name string) bool {
	if name == "lo" {
		return true
	}
	for _, pref := range []string{
		"docker", "br-", "veth", "virbr", "vnet", "tun", "tap", "cni", "flannel",
		"wg", "tailscale", "zt",
	} {
		if strings.HasPrefix(name, pref) {
			return true
		}
	}
	deviceLink := filepath.Join(nicSysRoot, name, "device")
	if _, err := os.Lstat(deviceLink); err != nil {
		if os.IsNotExist(err) {
			return true
		}
	}
	if slavePath := filepath.Join(nicSysRoot, name, "master"); slavePath != "" {
		if master, err := os.Readlink(filepath.Join(nicSysRoot, name, "master")); err == nil && strings.Contains(master, "bond") {
			return true
		}
	}
	if typPath := filepath.Join(nicSysRoot, name, "type"); typPath != "" {
		data, err := os.ReadFile(typPath)
		if err == nil && strings.TrimSpace(string(data)) != "1" {
			return true
		}
	}
	return false
}

// ListNICs returns physical-ish interfaces from sysfs.
func ListNICs() ([]NICInfo, error) {
	ents, err := os.ReadDir(nicSysRoot)
	if err != nil {
		return nil, err
	}
	var out []NICInfo
	for _, e := range ents {
		name := e.Name()
		if isVirtualIface(name) {
			continue
		}
		info := NICInfo{Name: name}
		if mac, err := os.ReadFile(filepath.Join(nicSysRoot, name, "address")); err == nil {
			info.MAC = strings.TrimSpace(string(mac))
		}
		if op, err := os.ReadFile(filepath.Join(nicSysRoot, name, "operstate")); err == nil {
			info.Up = strings.TrimSpace(string(op)) == "up"
		}
		if sp, err := os.ReadFile(filepath.Join(nicSysRoot, name, "speed")); err == nil {
			s := strings.TrimSpace(string(sp))
			if s != "" && s != "-1" {
				if n, err := strconv.Atoi(s); err == nil && n > 0 {
					info.Speed = fmt.Sprintf("%dMb/s", n)
				}
			}
		}
		out = append(out, info)
	}
	return out, nil
}
