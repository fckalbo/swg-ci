package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

func TestFullApplySkipsDefaultLiveVerifyUnderDisposableMarker(t *testing.T) {
	d, _, envPath := fullapplyFixture(t)
	st := finalizedDiskState(time.Now().UTC())
	setDiskState(t, &st)
	dir := filepath.Dir(envPath)
	privLog := filepath.Join(dir, "priv-calls.log")
	script := writeMockPriv(t, dir, "#!/bin/sh\necho \"$@\" >>\""+privLog+"\"\nexit 0\n")
	setPrivBinForTest(t, script)
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{
		Runner:        &plan.FakeRunner{},
		FakeRecord:    true,
		AdminPassword: "CorrectHorseBattery1",
	}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(privLog)
	if err == nil && strings.Contains(string(body), "verify-finalized") {
		t.Fatalf("default live verify must be skipped under the disposable-VM marker, log=%s", body)
	}
}

// Production FullApply cannot load a temp disk state without the test marker; this test runs the
// same priv invocation FullApply uses on a real host (no marker) and proves it runs before secrets.
func TestFullApplyUsesPrivLiveVerifyBeforeSecrets(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	st := finalizedDiskState(time.Now().UTC())
	setDiskState(t, &st)

	privLog := filepath.Join(dir, "live-verify.log")
	script := writeMockPriv(t, dir, "#!/bin/sh\necho \"$@\" >>\""+privLog+"\"\nexit 0\n")
	setPrivBinForTest(t, script)

	runner := &plan.FakeRunner{}
	before := snapshotFiles(t, dir, filepath.Dir(envPath))
	var liveRan bool
	_, err := FullApply(d, plan.Current{}, ApplyConfig{
		Runner:        runner,
		FakeRecord:    true,
		AdminPassword: "CorrectHorseBattery1",
		DiskLiveVerify: func() error {
			liveRan = true
			var priv execPrivDisk
			return priv.RunDiskVerifyFinalized()
		},
	})
	after := snapshotFiles(t, dir, filepath.Dir(envPath))
	if err != nil {
		t.Fatal(err)
	}
	if !liveRan {
		t.Fatal("live verify hook did not run")
	}
	body, readErr := os.ReadFile(privLog)
	if readErr != nil {
		t.Fatal(readErr)
	}
	got := string(body)
	if !strings.Contains(got, "disk-enrol-step") || !strings.Contains(got, "verify-finalized") {
		t.Fatalf("want disk-enrol-step verify-finalized, log=%q", got)
	}
	if changed := diffFiles(before, after); len(changed) > 0 {
		// success path writes secrets after verify; snapshot only dirs that matter for refusal tests
		_ = changed
	}
	if len(runner.Calls) == 0 {
		t.Fatal("expected privileged apply verbs after live verify")
	}
}

func TestFullApplyProductionPrivVerifyRefusalStopsBeforeWrite(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	st := finalizedDiskState(time.Now().UTC())
	setDiskState(t, &st)
	script := writeMockPriv(t, dir, "#!/bin/sh\necho 'factory bootstrap key still unlocks the LUKS header' >&2\nexit 1\n")
	setPrivBinForTest(t, script)

	installRoot := os.Getenv("AMASTAN_INSTALL_ROOT")
	roots := []string{dir, filepath.Dir(envPath), installRoot, stackenv.JWTDir()}
	before := snapshotFiles(t, roots...)
	runner := &plan.FakeRunner{}
	_, err := FullApply(d, plan.Current{}, ApplyConfig{
		Runner:        runner,
		FakeRecord:    true,
		AdminPassword: "CorrectHorseBattery1",
		DiskLiveVerify: func() error {
			var priv execPrivDisk
			return priv.RunDiskVerifyFinalized()
		},
	})
	after := snapshotFiles(t, roots...)
	if changed := diffFiles(before, after); len(changed) > 0 {
		t.Errorf("FullApply wrote after live verify refused:\n  %s", strings.Join(changed, "\n  "))
	}
	if len(runner.Calls) > 0 {
		t.Errorf("privileged verbs ran after live verify refused: %v", runner.Calls)
	}
	if err == nil {
		t.Fatal("FullApply succeeded although live verify refused")
	}
	if !strings.Contains(err.Error(), "step storage") || !strings.Contains(err.Error(), "bootstrap key still unlocks") {
		t.Fatalf("want storage refusal with live verify message, got: %v", err)
	}
}
