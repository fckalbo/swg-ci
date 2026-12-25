package update

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// TestW97InstallForTheModeCheck is the driver of tests/scripts/test_w9_7_r2_update_modes_units_lite.py
// (W9 item 7 round 2, Q-MODE): it installs a built bundle's config_paths and Wasm with the real
// installConfigAndWasm into W97_LIVE/opt/amastan (W97_STAGE is the bundle directory). Skipped
// unless both are set.
func TestW97InstallForTheModeCheck(t *testing.T) {
	stage, live := os.Getenv("W97_STAGE"), os.Getenv("W97_LIVE")
	if stage == "" || live == "" {
		t.Skip("driver for tests/scripts/test_w9_7_r2_update_modes_units_lite.py (W97_STAGE, W97_LIVE)")
	}
	marker := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(marker, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", live)
	m, _, err := LoadManifest(filepath.Join(stage, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := installConfigAndWasm(stage, m); err != nil {
		t.Fatal(err)
	}
}
