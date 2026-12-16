package diskencrypt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plantEnrolScript writes an executable first-boot-enrol.sh under dir at the repo-relative path the old
// DefaultScriptPath looked for, which touches marker when run.
func plantEnrolScript(t *testing.T, dir, marker string) string {
	t.Helper()
	p := filepath.Join(dir, "scripts", "productization", "disk-encryption", "first-boot-enrol.sh")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\ntouch '"+marker+"'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func chdirForTest(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

func TestEnrolScriptPathIsTheInstalledPath(t *testing.T) {
	// 02-stage-appliance-tag.sh extracts to /opt/amastan; packaging/host/disk-encryption.files installs
	// the script there 0755; amastan-luks-reencrypt-resume.service ExecStart uses the same path.
	const want = "/opt/amastan/scripts/productization/disk-encryption/first-boot-enrol.sh"
	if EnrolScriptPath != want || DefaultScriptPath() != want {
		t.Fatalf("EnrolScriptPath=%q DefaultScriptPath()=%q, want %q", EnrolScriptPath, DefaultScriptPath(), want)
	}
	unit, err := os.ReadFile(filepath.Join("..", "..", "..", "packaging", "host", "systemd", "amastan-luks-reencrypt-resume.service"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), "ExecStart="+want+" ") {
		t.Fatalf("resume unit does not run %s", want)
	}
}

// Setup and amastan-priv run as root and keep the caller's working directory. The old DefaultScriptPath
// preferred <cwd>/scripts/productization/disk-encryption/first-boot-enrol.sh, so a script planted there
// ran as root. It must never be chosen or run, with or without the disposable flag.
func TestPlantedEnrolScriptInWorkingDirNeverRuns(t *testing.T) {
	ClearDisposableMarkerOverrideForTest()
	if TestOverridesActive() || HostIsLabAppliance() {
		t.Skip("host carries a disposable or lab marker; production path not exercised")
	}
	tmp := t.TempDir()
	marker := filepath.Join(tmp, "planted-ran")
	planted := plantEnrolScript(t, tmp, marker)
	chdirForTest(t, tmp)

	for _, disposable := range []bool{false, true} {
		r := Runner{DisposableVM: disposable}
		err := r.RunScriptStep(StepUnlockBootstrap)
		if _, statErr := os.Stat(marker); statErr == nil {
			t.Fatalf("planted working-directory script ran (disposable=%v)", disposable)
		}
		if got := ResolveScriptPath(disposable, false); got != EnrolScriptPath {
			t.Fatalf("ResolveScriptPath(%v) = %q, want %q (planted %q)", disposable, got, EnrolScriptPath, planted)
		}
		if _, statErr := os.Stat(EnrolScriptPath); statErr != nil && err == nil {
			t.Fatalf("missing installed script must fail the step (disposable=%v)", disposable)
		}
	}
}

// The test-gated seam stays: a valid disposable marker plus AMASTAN_DISK_ENROL_SCRIPT selects that script,
// and the working directory still plays no part.
func TestEnrolScriptOverrideStillTestGated(t *testing.T) {
	tmp := t.TempDir()
	chdirForTest(t, tmp)
	plantEnrolScript(t, tmp, filepath.Join(tmp, "planted-ran"))
	override := filepath.Join(tmp, "override.sh")
	t.Setenv("AMASTAN_DISK_ENROL_SCRIPT", override)

	ClearDisposableMarkerOverrideForTest()
	if !TestOverridesActive() {
		if got := ResolveScriptPath(true, false); got != EnrolScriptPath {
			t.Fatalf("without marker got %q, want %q", got, EnrolScriptPath)
		}
	}
	touchDisposableMarker(t)
	if got := ResolveScriptPath(true, false); got != override {
		t.Fatalf("with marker + disposable got %q, want override %q", got, override)
	}
	if got := ResolveScriptPath(false, false); got != EnrolScriptPath {
		t.Fatalf("with marker, not disposable got %q, want %q", got, EnrolScriptPath)
	}
	if got := ResolveScriptPath(true, true); got != EnrolScriptPath {
		t.Fatalf("with marker on a lab appliance got %q, want %q", got, EnrolScriptPath)
	}
}
