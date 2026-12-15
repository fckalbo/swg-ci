package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W4-HW-d: global disk floor is 150 GB for every pack (founder 2026-12-10).
func TestGlobalMinDiskGiBIs150(t *testing.T) {
	if GlobalMinDiskGiB != 150 {
		t.Fatalf("GlobalMinDiskGiB = %d, want 150", GlobalMinDiskGiB)
	}
}

func TestEffectiveMinDiskRaisesPackBelowFloor(t *testing.T) {
	lite, _ := PackByID(PackCommunityLite)
	if lite.MinDiskGiB >= GlobalMinDiskGiB {
		t.Fatalf("fixture: Lite MinDiskGiB=%d should stay below the global floor for this test", lite.MinDiskGiB)
	}
	if got := EffectiveMinDiskGiB(lite); got != GlobalMinDiskGiB {
		t.Fatalf("EffectiveMinDiskGiB(Lite)=%d, want %d", got, GlobalMinDiskGiB)
	}
	biz, _ := PackByID(PackBusiness100)
	if biz.MinDiskGiB < GlobalMinDiskGiB {
		t.Fatalf("fixture: Business100 MinDiskGiB=%d should be >= floor", biz.MinDiskGiB)
	}
	if got := EffectiveMinDiskGiB(biz); got != biz.MinDiskGiB {
		t.Fatalf("EffectiveMinDiskGiB(Business100)=%d, want pack min %d", got, biz.MinDiskGiB)
	}
}

func TestAssessFitRefusesBelowGlobalFloor(t *testing.T) {
	lite, _ := PackByID(PackCommunityLite)
	hw := Hardware{CPUCores: 8, RAMGiB: 32, DiskGiB: GlobalMinDiskGiB - 1, DiskKnown: true}
	if AssessFit(hw, lite) != FitFail {
		t.Fatalf("%d GiB disk must FitFail against global floor %d", hw.DiskGiB, GlobalMinDiskGiB)
	}
	hw.DiskGiB = GlobalMinDiskGiB
	if AssessFit(hw, lite) == FitFail {
		t.Fatalf("%d GiB disk must not FitFail for Lite (CPU/RAM OK)", hw.DiskGiB)
	}
}

func TestDiskFloorRefusalMessageNamesGrowFix(t *testing.T) {
	msg := DiskFloorRefusalMessage(PackCommunityLite, 100)
	if !strings.Contains(msg, "150") {
		t.Fatalf("refusal must name the floor: %q", msg)
	}
	lower := strings.ToLower(msg)
	if !strings.Contains(lower, "grow") && !strings.Contains(lower, "shut down") {
		t.Fatalf("refusal must tell the operator how to fix (grow/shut down): %q", msg)
	}
}

func TestEncryptPlanNamesDiskSizeAndMinutes(t *testing.T) {
	p := EncryptPlan(200)
	if p.DiskGiB != 200 {
		t.Fatalf("DiskGiB=%d", p.DiskGiB)
	}
	if p.EstimateMinutes < 1 {
		t.Fatalf("EstimateMinutes=%d, want a positive estimate", p.EstimateMinutes)
	}
	s := p.PlainSummary()
	if !strings.Contains(s, "200") {
		t.Fatalf("summary must name disk size: %q", s)
	}
	if !strings.Contains(strings.ToLower(s), "encrypt") {
		t.Fatalf("summary must say encrypted: %q", s)
	}
	if !strings.Contains(s, "minute") {
		t.Fatalf("summary must give minutes: %q", s)
	}
}

func TestDataDiskMinGiBRefusesTiny(t *testing.T) {
	if DataDiskMinGiB < 1 {
		t.Fatal("DataDiskMinGiB must be set")
	}
	err := ValidateDataDiskCandidate(BlockDev{Path: "/dev/sdb", SizeGiB: DataDiskMinGiB - 1}, "/dev/sda")
	if err == nil {
		t.Fatal("disk below minimum must be refused")
	}
	err = ValidateDataDiskCandidate(BlockDev{Path: "/dev/sdb", SizeGiB: DataDiskMinGiB}, "/dev/sda")
	if err != nil {
		t.Fatalf("disk at minimum must pass: %v", err)
	}
	err = ValidateDataDiskCandidate(BlockDev{Path: "/dev/sda", SizeGiB: 500}, "/dev/sda")
	if err == nil {
		t.Fatal("root disk must be refused as data disk")
	}
}

func TestPartitionedInUseOnlyWhenPartitionsExist(t *testing.T) {
	root := t.TempDir()
	mustMk := func(p string) {
		t.Helper()
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile := func(p, b string) {
		t.Helper()
		mustMk(filepath.Dir(p))
		if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustMk(root + "/sdb/device")
	writeFile(root+"/sdb/size", "20971520\n")
	if partitionedInUse(root, "sdb") {
		t.Fatal("empty disk must not be treated as partitioned")
	}
	writeFile(root+"/sdb/sdb1/partition", "1\n")
	if !partitionedInUse(root, "sdb") {
		t.Fatal("disk with sdb1 must be treated as partitioned")
	}
}

func TestDiskUsageAlertThresholds(t *testing.T) {
	if DiskUsageWarnPercent != 80 || DiskUsageCritPercent != 90 {
		t.Fatalf("alert thresholds want 80/90, got warn=%d crit=%d", DiskUsageWarnPercent, DiskUsageCritPercent)
	}
	u := DiskUsageReport{
		TotalBytes: 100, UsedBytes: 85,
		ByCategory: map[string]int64{"logs": 40, "activity": 20, "evidence": 10, "backups": 10, "images": 5},
	}
	if u.AlertLevel() != "warn" {
		t.Fatalf("85%% → %q, want warn", u.AlertLevel())
	}
	u.UsedBytes = 91
	if u.AlertLevel() != "crit" {
		t.Fatalf("91%% → %q, want crit", u.AlertLevel())
	}
	u.UsedBytes = 50
	if u.AlertLevel() != "" {
		t.Fatalf("50%% → %q, want empty", u.AlertLevel())
	}
}
