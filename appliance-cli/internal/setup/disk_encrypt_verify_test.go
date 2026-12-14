package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func noProductionTestMarker(t *testing.T) {
	t.Helper()
	diskencrypt.SetDisposableMarkerPathForTest(filepath.Join(t.TempDir(), "absent-marker"))
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
}

func writeMockPriv(t *testing.T, dir string, body string) string {
	t.Helper()
	script := filepath.Join(dir, "mock-amastan-priv.sh")
	if body == "" {
		body = "#!/bin/sh\necho \"$@\" >>\"" + filepath.Join(dir, "priv-calls.log") + "\"\nexit 0\n"
	}
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

// W2-M fix round 2: on a production host (no disposable-VM marker), live verify uses amastan-priv.
func TestDiskLiveVerifyDefaultWithoutDisposableMarker(t *testing.T) {
	noProductionTestMarker(t)
	var cfg ApplyConfig
	if cfg.diskLiveVerify() == nil {
		t.Fatal("diskLiveVerify must run on hosts without the test marker")
	}
}

func TestRunDiskVerifyFinalizedWithoutMarkerRecordsPrivArgv(t *testing.T) {
	noProductionTestMarker(t)
	dir := t.TempDir()
	log := filepath.Join(dir, "priv-calls.log")
	script := writeMockPriv(t, dir, "#!/bin/sh\necho \"$@\" >>\""+log+"\"\nexit 0\n")
	setPrivBinForTest(t, script)
	var priv execPrivDisk
	if err := priv.RunDiskVerifyFinalized(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(body); !strings.Contains(got, "disk-enrol-step") || !strings.Contains(got, "verify-finalized") {
		t.Fatalf("want disk-enrol-step verify-finalized in priv log, got %q", got)
	}
}

func TestRunDiskVerifyFinalizedUnknownStepFailClosed(t *testing.T) {
	noProductionTestMarker(t)
	dir := t.TempDir()
	script := writeMockPriv(t, dir, "#!/bin/sh\necho 'priv: unknown disk enrol step' >&2\nexit 2\n")
	setPrivBinForTest(t, script)
	var priv execPrivDisk
	err := priv.RunDiskVerifyFinalized()
	if err == nil {
		t.Fatal("old priv that rejects verify-finalized must fail closed")
	}
	if !strings.Contains(err.Error(), "unknown disk enrol step") {
		t.Fatalf("want plain operator message, got %v", err)
	}
}
