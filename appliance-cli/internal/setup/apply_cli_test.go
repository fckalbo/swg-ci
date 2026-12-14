package setup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/answers"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestApplyRequiresConfirmAndUsesFixtureRunner(t *testing.T) {
	dir := t.TempDir()
	applyFixtureEnv(t, dir)
	path := saveAnswersWithPasswordFiles(t, dir, answers.ExampleAfterDiskEnrol(), "CorrectHorseBattery1", "BatteryStaple2Horse")
	stderr := &bytes.Buffer{}
	code := Run([]string{"--from", path, "--apply"}, &bytes.Buffer{}, stderr)
	if code != 2 || !strings.Contains(stderr.String(), "--confirm") {
		t.Fatalf("want confirm gate, got %d %s", code, stderr)
	}
	stdout := &bytes.Buffer{}
	stderr.Reset()
	code = Run([]string{"--from", path, "--apply", "--confirm"}, stdout, stderr)
	if code != 0 {
		t.Fatalf("fixture apply: %d %s", code, stderr)
	}
	out := stdout.String()
	if !strings.Contains(out, "recorded") || !strings.Contains(out, "stack not started") {
		t.Fatal(out)
	}
}

func TestApplyExampleDefaultClosed(t *testing.T) {
	ex := answers.Example()
	if ex.Traffic.FailMode != "closed" {
		t.Fatalf("example fail_mode: %q", ex.Traffic.FailMode)
	}
}

func TestApplyExecRequiresPrivBinary(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	applyFixtureEnv(t, dir)
	_ = os.Unsetenv("AMASTAN_SETUP_APPLY_FAKE")
	path := saveAnswersWithPasswordFiles(t, dir, answers.ExampleAfterDiskEnrol(), "CorrectHorseBattery1", "BatteryStaple2Horse")
	t.Setenv("AMASTAN_PRIV_BIN", filepath.Join(dir, "missing-amastan-priv"))
	stderr := &bytes.Buffer{}
	code := Run([]string{"--from", path, "--apply", "--confirm"}, &bytes.Buffer{}, stderr)
	if code != 1 || !strings.Contains(stderr.String(), "not found") {
		t.Fatalf("want missing priv, got %d %s", code, stderr)
	}
}

func TestApplyExecInvokesPrivBinary(t *testing.T) {
	dir := t.TempDir()
	installFakeDocker(t, dir)
	script := filepath.Join(dir, "mock-priv.sh")
	body := "#!/bin/sh\necho \"$@\" >>" + filepath.Join(dir, "calls.log") + "\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	ex := answers.ExampleAfterDiskEnrol()
	ex.Identity.Hostname = "swg-apply-test"
	path := saveAnswersWithPasswordFiles(t, dir, ex, "CorrectHorseBattery1", "BatteryStaple2Horse")
	applyFixtureEnv(t, dir)
	_ = os.Unsetenv("AMASTAN_SETUP_APPLY_FAKE")
	t.Setenv("AMASTAN_PRIV_BIN", script)
	t.Setenv("AMASTAN_APPLY_STATEDIR", filepath.Join(dir, "statedir"))
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	code := Run([]string{"--from", path, "--apply", "--confirm"}, stdout, stderr)
	if code != 1 {
		t.Fatalf("apply: want 1 without systemd stack, got %d stderr=%s stdout=%s", code, stderr, stdout)
	}
	logData, err := os.ReadFile(filepath.Join(dir, "calls.log"))
	if err != nil {
		t.Fatal(err)
	}
	logBody := string(logData)
	if !strings.Contains(logBody, "set-hostname") || !strings.Contains(logBody, "runtime-set") {
		t.Fatal(logBody)
	}
	// B6.6: the console password hash goes to amastan-priv before setup-finish.
	staging := filepath.Join(dir, "console-password.staging")
	if !strings.Contains(logBody, "console-password-install "+staging) {
		t.Fatalf("console-password-install not invoked:\n%s", logBody)
	}
	if strings.Index(logBody, "console-password-install") > strings.Index(logBody, "setup-finish") {
		t.Fatalf("console-password-install must run before setup-finish:\n%s", logBody)
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatal("staging file must be removed after the verb")
	}
	if !strings.Contains(stderr.String(), "stack is not active") {
		t.Fatalf("stderr=%s", stderr)
	}
}

// runApplyWithMockPriv applies the example answers with a mock amastan-priv and returns its call log.
func runApplyWithMockPriv(t *testing.T, modules string) string {
	t.Helper()
	dir := t.TempDir()
	installFakeDocker(t, dir)
	script := filepath.Join(dir, "mock-priv.sh")
	body := "#!/bin/sh\necho \"$@\" >>" + filepath.Join(dir, "calls.log") + "\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	ex := answers.ExampleAfterDiskEnrol()
	ex.Identity.Hostname = "swg-apply-test"
	path := saveAnswersWithPasswordFiles(t, dir, ex, "CorrectHorseBattery1", "BatteryStaple2Horse")
	applyFixtureEnv(t, dir)
	_ = os.Unsetenv("AMASTAN_SETUP_APPLY_FAKE")
	t.Setenv("AMASTAN_PRIV_BIN", script)
	t.Setenv("AMASTAN_APPLY_STATEDIR", filepath.Join(dir, "statedir"))
	t.Setenv("AMASTAN_COMMUNITY_MODULES", modules)
	// exit code 1 (no systemd stack here) is expected; the runtime-set calls come before it.
	Run([]string{"--from", path, "--apply", "--confirm"}, &bytes.Buffer{}, &bytes.Buffer{})
	logData, err := os.ReadFile(filepath.Join(dir, "calls.log"))
	if err != nil {
		t.Fatal(err)
	}
	return string(logData)
}

func TestSetupApplyWritesTheModuleKeys(t *testing.T) {
	log := runApplyWithMockPriv(t, "core,ai_guard")
	if !strings.Contains(log, "runtime-set AMASTAN_COMMUNITY_MODULES=core,ai_guard\n") {
		t.Fatal(log)
	}
	if !strings.Contains(log, "runtime-set SWG_MODULES_ENABLED=") {
		t.Fatal(log)
	}
}

func TestSetupApplyWithoutOverrideWritesNoModuleKeys(t *testing.T) {
	log := runApplyWithMockPriv(t, "")
	if strings.Contains(log, "AMASTAN_COMMUNITY_MODULES") || strings.Contains(log, "SWG_MODULES_ENABLED") {
		t.Fatal(log)
	}
}
