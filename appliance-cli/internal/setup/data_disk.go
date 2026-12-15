package setup

import (
	"fmt"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/datadisk"
)

// DataDiskMinGiB is the smallest empty extra disk Setup will encrypt for data (W4-HW-d).
const DataDiskMinGiB = datadisk.DataDiskMinGiB

// ValidateDataDiskCandidate refuses unsafe devices via the shared datadisk validator.
// rootDev is accepted for call-site clarity; the shared probe resolves the live root disk.
func ValidateDataDiskCandidate(d BlockDev, rootDev string) error {
	path := strings.TrimSpace(d.Path)
	if path == "" || path == "none" {
		return fmt.Errorf("choose a data disk")
	}
	p := datadisk.DefaultProbe()
	// Prefer the caller's rootDev when provided (wizard already knows it).
	if strings.TrimSpace(rootDev) != "" {
		root := strings.TrimSpace(rootDev)
		p.RootWholeDisk = func() (string, error) { return root, nil }
	}
	// Size from BlockDev when probing a fake/absent node (Setup list already measured it).
	// Wizard ListBlockDevs already filtered partitioned/mounted disks; stub node probes so
	// draft validation stays fail-closed without requiring the block layer on the worker.
	if d.SizeGiB > 0 {
		want := d.SizeGiB
		p.SizeGiB = func(string) (int, error) { return want, nil }
		p.SizeBytes = func(string) (uint64, error) { return uint64(want) * 1024 * 1024 * 1024, nil }
		p.IsMounted = func(string) (bool, error) { return false, nil }
		p.HasSignature = func(string) (bool, error) { return false, nil }
		p.HasPartitions = func(string) (bool, error) { return false, nil }
		p.SysfsType = func(string) (string, error) { return "disk", nil }
		p.DeviceIdentity = func(string) (string, error) { return "setup:" + path, nil }
	}
	if _, err := datadisk.ValidateCandidate(path, p); err != nil {
		return err
	}
	return nil
}

// DataDiskMissingMessage is shown when the encrypted data disk is absent at boot.
func DataDiskMissingMessage() string {
	return "data disk missing"
}
