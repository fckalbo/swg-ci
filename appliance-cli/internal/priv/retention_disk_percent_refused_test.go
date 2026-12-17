package priv

import (
	"strings"
	"testing"
)

// The "keep within X% of the disk" option was removed from Setup (W4-HW-d r3) and
// nothing on the appliance writes or reads RETENTION_DISK_PERCENT any more, so
// amastan-priv runtime-set must refuse it like any other unknown key.
func TestRuntimeSetRefusesRetentionDiskPercent(t *testing.T) {
	for _, v := range []string{"10", "20", "50", "80"} {
		err := Parse(VerbRuntimeSet, []string{"RETENTION_DISK_PERCENT=" + v})
		if err == nil {
			t.Fatalf("RETENTION_DISK_PERCENT=%s must be refused", v)
		}
		if !strings.Contains(err.Error(), "not allowed") {
			t.Fatalf("RETENTION_DISK_PERCENT=%s: want allowlist refusal, got %v", v, err)
		}
	}
	if _, ok := runtimeKeys["RETENTION_DISK_PERCENT"]; ok {
		t.Fatal("RETENTION_DISK_PERCENT still in the runtime-set allowlist")
	}
}
