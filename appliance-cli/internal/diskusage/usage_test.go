package diskusage

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectCategoriesAndAlerts(t *testing.T) {
	root := t.TempDir()
	write := func(rel string, n int) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("var/log/a", 40)
	write("var/lib/amastan/activity/b", 20)
	write("var/lib/amastan/evidence/c", 10)
	write("var/lib/amastan/backup/d", 10)
	write("var/lib/docker/e", 5)

	r := Collect(root, 100)
	if r.ByCategory["logs"] != 40 || r.ByCategory["activity"] != 20 {
		t.Fatalf("categories: %+v", r.ByCategory)
	}
	if r.UsedBytes != 85 {
		t.Fatalf("used=%d", r.UsedBytes)
	}
	if r.Alert != "warn" {
		t.Fatalf("alert=%q want warn", r.Alert)
	}
	r = Collect(root, 90)
	// used capped to total → 90/90 = 100% → crit
	if r.Alert != "crit" {
		t.Fatalf("alert=%q want crit", r.Alert)
	}
}

func TestAlertThresholds(t *testing.T) {
	if WarnPercent != 80 || CritPercent != 90 {
		t.Fatalf("thresholds %d/%d", WarnPercent, CritPercent)
	}
}
