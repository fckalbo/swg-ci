package setup

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Hardware is detected server capacity (no network addresses).
type Hardware struct {
	CPUCores         int
	RAMGiB           int
	HasGPU           bool
	DiskGiB          int
	DiskKnown        bool
	NICCount         int
	NICs             []string
	NICInfos         []NICInfo
	PhysicalNICCount int  // distinct physical NICs (Isolated gate; excludes bonds/VLANs)
	MemoryBallooned  bool // virtio_balloon / hv_balloon loaded — MemTotal may read low
}

// Detector reads host hardware; inject a fake in tests.
type Detector interface {
	Detect() (Hardware, error)
}

// HostDetector probes Linux /proc and sysfs.
type HostDetector struct{}

func (HostDetector) Detect() (Hardware, error) {
	var hw Hardware
	cpu, err := readCPUCount()
	if err != nil {
		return hw, err
	}
	ram, err := readRAMGiB()
	if err != nil {
		return hw, err
	}
	disk := detectDiskCapacity()
	nicInfos, err := ListNICs()
	if err != nil {
		return hw, err
	}
	var names []string
	for _, n := range nicInfos {
		names = append(names, n.Name)
	}
	hw.CPUCores = cpu
	hw.RAMGiB = ram
	hw.DiskGiB = disk.RootGiB
	hw.DiskKnown = disk.RootKnown
	hw.NICCount = len(names)
	hw.NICs = names
	hw.NICInfos = nicInfos
	hw.PhysicalNICCount = CountPhysicalNICs(nicInfos)
	hw.HasGPU = gpuPresent()
	pf := RunPreflight()
	hw.MemoryBallooned = pf.MemoryBallooned
	return hw, nil
}

func readCPUCount() (int, error) {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return 0, err
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "processor") {
			n++
		}
	}
	if n < 1 {
		return 1, nil
	}
	return n, nil
}

func readRAMGiB() (int, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := s.Text()
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			break
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, err
		}
		return int((kb + 512*1024 - 1) / (1024 * 1024)), nil
	}
	return 0, fmt.Errorf("MemTotal not found")
}

func gpuPresent() bool {
	ents, err := os.ReadDir("/dev")
	if err != nil {
		return false
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "nvidia") {
			return true
		}
	}
	return false
}
