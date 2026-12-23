package update

// W9-1 R4i item 3 (design w9-1-siem-tls §14.18): the rollback point carries the previous
// SWG_COMPOSE_CMD / SWG_MODULES_ENABLED as point.json "runtime_argv". readPointManifest decodes
// with DisallowUnknownFields, so until pointManifest has RuntimeArgv (omitempty) such a point does
// not load and the rollback could not run. The first test fails before the code for that reason.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// pointSlot makes AMASTAN_UPDATE_ROOT honoured (test-gated by the disposable marker, as testRoot)
// and returns the rollback point directory.
func pointSlot(t *testing.T) string {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(marker, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_UPDATE_ROOT", t.TempDir())
	slot := filepath.Join(Root(), rollbackPointName)
	if err := os.MkdirAll(slot, 0o700); err != nil {
		t.Fatal(err)
	}
	return slot
}

func writePoint(t *testing.T, slot, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(slot, slotPointName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAPointCarryingRuntimeArgvStillLoads(t *testing.T) {
	writePoint(t, pointSlot(t), `{"format": 1, "task_id": "t1", "created_at": "2026-12-22T00:00:00Z", "files": [], "created_dirs": [],
  "runtime_argv": {"compose_cmd": "docker compose -p amastan-community -f docker-compose.yml --profile appliance", "modules_enabled": "core,rbi"}}`)
	pm, err := readPointManifest(rollbackPointName)
	if err != nil {
		t.Fatalf("a point with runtime_argv does not load: %v", err)
	}
	if pm == nil {
		t.Fatal("point.json not read")
	}
}

// A point taken before this change (no runtime_argv) still loads: guard, passes before by design.
func TestAPointWithoutRuntimeArgvStillLoads(t *testing.T) {
	writePoint(t, pointSlot(t), `{"format": 1, "created_at": "2026-12-22T00:00:00Z", "files": [], "created_dirs": []}`)
	if _, err := readPointManifest(rollbackPointName); err != nil {
		t.Fatalf("an old point no longer loads: %v", err)
	}
}
