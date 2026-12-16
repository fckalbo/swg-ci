package selftest

import (
	"strings"
	"testing"
)

// The ST-11 warning used to send the operator to "amastan setup storage" to lower log
// retention, but Setup has no retention setting: age retention lives in Admin UI ›
// Settings › Retention.
func TestDiskWarnFixPointsToSettingsRetention(t *testing.T) {
	r := &Runner{DiskPaths: []string{"/"}, Statfs: func(string) (float64, error) { return 85, nil }}
	c := r.Disk()
	if c.Status != Warn {
		t.Fatalf("85%% must warn, got %v", c.Status)
	}
	if strings.Contains(c.Fix, "setup storage") || !strings.Contains(c.Fix, "Settings › Retention") {
		t.Fatalf("ST-11 fix must point to Admin UI › Settings › Retention, got %q", c.Fix)
	}
}
