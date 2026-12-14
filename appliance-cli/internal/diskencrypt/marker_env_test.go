package diskencrypt

import "testing"

func TestImageBuildEnvRefusedWithoutDisposableMarker(t *testing.T) {
	t.Setenv("AMASTAN_IMAGE_BUILD", "1")
	t.Setenv("AMASTAN_IMAGE_BUILD_MARKER", "/tmp/evil-marker")
	t.Setenv("AMASTAN_INSTALL_ROOT", "/tmp/evil-root")
	if err := ValidateProductionEnrolEnv(true, false); err == nil {
		t.Fatal("expected refusal when production host lacks disposable marker")
	}
}
