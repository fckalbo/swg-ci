package setup

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// BlockDev is one selectable data disk candidate.
type BlockDev struct {
	Path      string // /dev/sdX
	SizeGiB   int
	Model     string
	Removable bool
}

var blockSysRoot = "/sys/block"

// SetBlockSysRootForTest overrides /sys/block for tests.
func SetBlockSysRootForTest(root string) {
	blockSysRoot = root
}

// ResetBlockSysRootForTest restores default sysfs block root.
func ResetBlockSysRootForTest() {
	blockSysRoot = "/sys/block"
}

// ListBlockDevs lists block devices suitable for a separate data disk.
func ListBlockDevs(rootMount string) ([]BlockDev, error) {
	if rootMount == "" {
		rootMount = findRootBlockDev()
	}
	sys := blockSysRoot
	ents, err := os.ReadDir(sys)
	if err != nil {
		return nil, err
	}
	var out []BlockDev
	for _, e := range ents {
		name := e.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "dm-") || strings.HasPrefix(name, "sr") {
			continue
		}
		devPath := "/dev/" + name
		if devPath == rootMount || name == filepath.Base(rootMount) {
			continue
		}
		rem, _ := readSysBool(filepath.Join(sys, name, "removable"))
		if rem {
			continue
		}
		if mounted, _ := blockDeviceMounted(devPath); mounted {
			continue
		}
		if partitionedInUse(sys, name) {
			continue
		}
		sizeGiB := readSizeGiB(filepath.Join(sys, name, "size"))
		model := readBlockModel(sys, name)
		out = append(out, BlockDev{Path: devPath, SizeGiB: sizeGiB, Model: model, Removable: rem})
	}
	return out, nil
}

func findRootBlockDev() string {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 4096)
	n, _ := f.Read(buf)
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "/" {
			return fields[0]
		}
	}
	return ""
}

func readSysBool(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(data)) == "1", nil
}

func readSizeGiB(sectorsPath string) int {
	data, err := os.ReadFile(sectorsPath)
	if err != nil {
		return 0
	}
	sectors, err := parseUint(strings.TrimSpace(string(data)))
	if err != nil || sectors == 0 {
		return 0
	}
	return int(sectors * 512 / (1024 * 1024 * 1024))
}

func parseUint(s string) (uint64, error) {
	var n uint64
	_, err := fmt.Sscan(s, &n)
	return n, err
}

func readBlockModel(sys, name string) string {
	data, err := os.ReadFile(filepath.Join(sys, name, "device", "model"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func blockDeviceMounted(dev string) (bool, error) {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == dev {
			return true, nil
		}
	}
	return false, nil
}

func partitionedInUse(sys, name string) bool {
	children, err := os.ReadDir(filepath.Join(sys, name))
	if err != nil || len(children) == 0 {
		return false
	}
	for _, c := range children {
		if !strings.Contains(c.Name(), name) {
			continue
		}
		mp := filepath.Join(sys, name, c.Name(), "holders")
		if ents, err := os.ReadDir(mp); err == nil && len(ents) > 0 {
			return true
		}
	}
	return len(children) > 0
}

type lsblkJSON struct {
	Blockdevices []struct {
		Name       string `json:"name"`
		Size       string `json:"size"`
		Type       string `json:"type"`
		Mountpoint string `json:"mountpoint"`
		Model      string `json:"model"`
		RM         bool   `json:"rm"`
	} `json:"blockdevices"`
}

// ListBlockDevsLsblk uses lsblk -J when sysfs scan is inconclusive (best-effort).
func ListBlockDevsLsblk() ([]BlockDev, error) {
	out, err := exec.Command("lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,MOUNTPOINT,MODEL,RM").Output()
	if err != nil {
		return nil, err
	}
	var j lsblkJSON
	if err := json.Unmarshal(out, &j); err != nil {
		return nil, err
	}
	var devs []BlockDev
	for _, b := range j.Blockdevices {
		if b.Type != "disk" {
			continue
		}
		if b.RM || b.Mountpoint == "/" {
			continue
		}
		devs = append(devs, BlockDev{
			Path:      "/dev/" + b.Name,
			Model:     strings.TrimSpace(b.Model),
			Removable: b.RM,
		})
	}
	return devs, nil
}
