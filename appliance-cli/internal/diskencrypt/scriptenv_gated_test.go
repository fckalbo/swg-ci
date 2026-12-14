package diskencrypt

import (
	"os"
	"path/filepath"
	"testing"
)

func touchDisposableMarker(t *testing.T) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	SetDisposableMarkerPathForTest(p)
	t.Cleanup(ClearDisposableMarkerOverrideForTest)
}

func TestEachTestGatedEnvIgnoredWithoutMarker(t *testing.T) {
	for _, k := range enrolTestEnvAllowlist {
		if k == "AMASTAN_I_AM_A_DISPOSABLE_VM" {
			continue
		}
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, "injected")
			if err := ValidateProductionEnrolEnv(true, false); err == nil {
				t.Fatalf("without marker expected refusal for %s", k)
			}
		})
	}
}

func TestTestGatedEnvAllowedWithMarker(t *testing.T) {
	touchDisposableMarker(t)
	t.Setenv("AMASTAN_SKIP_INITRAMFS", "1")
	if err := ValidateProductionEnrolEnv(true, false); err != nil {
		t.Fatalf("with marker: %v", err)
	}
	env := ScriptEnvironment(true, false)
	found := false
	for _, e := range env {
		if e == "AMASTAN_SKIP_INITRAMFS=1" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected SKIP_INITRAMFS in script env")
	}
}
