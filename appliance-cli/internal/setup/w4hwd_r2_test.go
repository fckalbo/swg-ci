package setup

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/datadisk"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
)

// W4-HW-d r2 P1: FullApply must enrol the chosen data disk through the priv verb.
func TestFullApplyEnrolsChosenDataDiskViaPrivVerb(t *testing.T) {
	d, _, _ := fullapplyFixture(t)
	d.Pack = PackBusiness100
	d.Storage.DataDisk = "/dev/sdb"
	runner := &plan.FakeRunner{}
	_, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range runner.Calls {
		if c.Verb == "data-disk-enrol" {
			found = true
			if len(c.Args) != 1 || c.Args[0] != "/dev/sdb" {
				t.Fatalf("data-disk-enrol args=%v", c.Args)
			}
		}
	}
	if !found {
		t.Fatal("FullApply must run data-disk-enrol for a chosen disk")
	}
}

func TestValidateDataDiskCandidateUsesSharedConfinement(t *testing.T) {
	// Setup must refuse the same unsafe paths as the priv verb (shared datadisk validator).
	err := ValidateDataDiskCandidate(BlockDev{Path: "/dev/mapper/cryptroot", SizeGiB: 200}, "/dev/sda")
	if err == nil {
		t.Fatal("Setup must refuse /dev/mapper/cryptroot")
	}
	err = ValidateDataDiskCandidate(BlockDev{Path: "/dev/../sda", SizeGiB: 200}, "/dev/vda")
	if err == nil {
		t.Fatal("Setup must refuse /dev/../sda")
	}
	err = ValidateDataDiskCandidate(BlockDev{Path: "/dev/sda1", SizeGiB: 200}, "/dev/sda")
	if err == nil {
		t.Fatal("Setup must refuse a partition")
	}
}

func TestDataDiskMinMatchesSharedConstant(t *testing.T) {
	if DataDiskMinGiB != datadisk.DataDiskMinGiB {
		t.Fatalf("setup.DataDiskMinGiB=%d datadisk=%d", DataDiskMinGiB, datadisk.DataDiskMinGiB)
	}
}

// The "keep within X% of the disk" option was removed: nothing on the appliance enforced it.
// See w4hwd_r3_test.go (TestStorage*DiskPercent*) for the tests that replace this one.
