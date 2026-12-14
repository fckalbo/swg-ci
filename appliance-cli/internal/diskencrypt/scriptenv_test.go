package diskencrypt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScriptEnvironmentStripsTestOverridesOnProduction(t *testing.T) {
	t.Setenv("AMASTAN_REENCRYPT_RESILIENCE", "none")
	t.Setenv("AMASTAN_DISK_ENROL_SCRIPT", "/tmp/evil.sh")
	env := ScriptEnvironment(false, false)
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "AMASTAN_REENCRYPT_RESILIENCE") {
		t.Fatalf("production env leaked test override: %q", joined)
	}
	if strings.Contains(joined, "AMASTAN_DISK_ENROL_SCRIPT") {
		t.Fatalf("production env leaked script override: %q", joined)
	}
}

func TestScriptEnvironmentAllowsTestOverridesOnDisposableVM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	SetDisposableMarkerPathForTest(p)
	t.Cleanup(ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_REENCRYPT_RESILIENCE", "none")
	env := ScriptEnvironment(true, false)
	found := false
	for _, e := range env {
		if e == "AMASTAN_REENCRYPT_RESILIENCE=none" {
			found = true
		}
	}
	if !found {
		t.Fatalf("disposable VM should forward test resilience: %v", env)
	}
}

func TestScriptEnvironmentBlocksTestOverridesOnLabAppliance(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "lab-appliance")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = marker
	t.Setenv("AMASTAN_REENCRYPT_RESILIENCE", "none")
	env := ScriptEnvironment(true, true)
	for _, e := range env {
		if strings.HasPrefix(e, "AMASTAN_REENCRYPT_RESILIENCE=") {
			t.Fatalf("lab appliance must not forward test overrides: %v", env)
		}
	}
}

func TestValidateProductionEnrolEnv(t *testing.T) {
	t.Setenv("AMASTAN_SKIP_INITRAMFS", "1")
	if err := ValidateProductionEnrolEnv(false, false); err == nil {
		t.Fatal("expected refusal when test var set on production")
	}
	if err := ValidateProductionEnrolEnv(true, false); err == nil {
		t.Fatal("expected refusal without disposable marker file")
	}
	p := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	SetDisposableMarkerPathForTest(p)
	t.Cleanup(ClearDisposableMarkerOverrideForTest)
	if err := ValidateProductionEnrolEnv(true, false); err != nil {
		t.Fatalf("disposable VM with marker: %v", err)
	}
}

func TestConsoleTestEnvIgnoredWithoutMarker(t *testing.T) {
	t.Setenv("AMASTAN_RECOVERY_HASH", "/tmp/evil.argon2")
	if p := ResolveRecoveryHashPath(); p != "/etc/amastan/recovery.codehash" {
		t.Fatalf("recovery hash path=%q", p)
	}
	t.Setenv("AMASTAN_CONSOLE_PASSWORD_HASH", "/tmp/evil.argon2")
	if p := ResolveConsolePasswordHashPath(); p != "/etc/amastan/console-password.argon2" {
		t.Fatalf("console password hash path=%q", p)
	}
	t.Setenv("AMASTAN_PAM_HELPER", "/tmp/evil-pam")
	if p := ResolvePAMHelperPath(); p != filepath.Join("/usr/libexec/amastan", "amastan-pamverify") {
		t.Fatalf("pam helper=%q", p)
	}
	t.Setenv("AMASTAN_PRIV_AUDIT", "/tmp/evil.log")
	if p := ResolvePrivAuditPath(); p != "/var/log/amastan/priv.log" {
		t.Fatalf("priv audit=%q", p)
	}
}
