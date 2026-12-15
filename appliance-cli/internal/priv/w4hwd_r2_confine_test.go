package priv

import "testing"

// W4-HW-d round 2 P1: data-disk-enrol must refuse unsafe device paths at Parse.
func TestDataDiskEnrolRefusesTraversal(t *testing.T) {
	if err := Parse(VerbDataDiskEnrol, []string{"/dev/../sda"}); err == nil {
		t.Fatal("data-disk-enrol must refuse /dev/../sda")
	}
}

func TestDataDiskEnrolRefusesMapper(t *testing.T) {
	if err := Parse(VerbDataDiskEnrol, []string{"/dev/mapper/cryptroot"}); err == nil {
		t.Fatal("data-disk-enrol must refuse /dev/mapper/cryptroot")
	}
}

func TestDataDiskEnrolRefusesPartition(t *testing.T) {
	for _, p := range []string{"/dev/sda1", "/dev/nvme0n1p1", "/dev/vda2"} {
		if err := Parse(VerbDataDiskEnrol, []string{p}); err == nil {
			t.Fatalf("data-disk-enrol must refuse partition %s", p)
		}
	}
}

func TestDataDiskEnrolRefusesLoopAndDM(t *testing.T) {
	for _, p := range []string{"/dev/loop0", "/dev/dm-0"} {
		if err := Parse(VerbDataDiskEnrol, []string{p}); err == nil {
			t.Fatalf("data-disk-enrol must refuse %s", p)
		}
	}
}

func TestDataDiskEnrolAcceptsWholeDiskShape(t *testing.T) {
	for _, p := range []string{"/dev/sdb", "/dev/vdb", "/dev/nvme1n1", "/dev/xvdb"} {
		if err := Parse(VerbDataDiskEnrol, []string{p}); err != nil {
			t.Fatalf("whole disk %s must parse: %v", p, err)
		}
	}
}
