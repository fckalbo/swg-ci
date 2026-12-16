package datadisk

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/blockdev/blockdevtest"
)

// The system disk behind / on a built appliance (LVM inside LUKS), with the real util-linux 2.39 answers
// (tests/fixtures/blockdev): no PKNAME for vg0-root, every descendant without -d. Before the fix the walk
// stopped at "LVM parent for /dev/mapper/vg0-root not found", so no data disk could ever be validated.
func TestRootWholeDiskLiveOnApplianceLayout(t *testing.T) {
	blockdevtest.Install(t)
	got, err := rootWholeDiskLive()
	if err != nil {
		t.Fatalf("root whole disk: %v", err)
	}
	if got != "/dev/vda" {
		t.Fatalf("got %q, want /dev/vda", got)
	}
	typ, err := sysfsTypeLive("/dev/vdb")
	if err != nil || typ != "disk" {
		t.Fatalf("an empty extra disk is TYPE disk, got %q, %v", typ, err)
	}
	if typ, err := sysfsTypeLive("/dev/vda"); err != nil || typ != "disk" {
		t.Fatalf("the system disk's own TYPE is disk (not its partitions), got %q, %v", typ, err)
	}
}
