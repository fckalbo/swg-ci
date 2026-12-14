package setup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateTimezoneOnHost(t *testing.T) {
	if err := ValidateTimezone("UTC"); err != nil {
		t.Skip("host zoneinfo unavailable:", err)
	}
	if err := ValidateTimezone("Not/AZone"); err == nil {
		t.Fatal("expected invalid zone error")
	}
}

func TestSearchTimezones(t *testing.T) {
	root := t.TempDir()
	for _, z := range []string{"UTC", "Europe/Paris", "America/New_York"} {
		dir := filepath.Join(root, filepath.Dir(z))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, z), []byte("TZif"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	SetZoneinfoRootForTest(root)
	t.Cleanup(ResetZoneinfoRootForTest)
	matches := SearchTimezones("europe", 5)
	if len(matches) != 1 || matches[0] != "Europe/Paris" {
		t.Fatalf("%v", matches)
	}
}
