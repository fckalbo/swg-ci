package setup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func setPrivBinForTest(t *testing.T, bin string) {
	t.Helper()
	privBinForTest = bin
	t.Cleanup(func() { privBinForTest = "" })
}

// Without the disposable-VM marker, AMASTAN_PRIV_BIN must never steer production priv resolution.
func TestResolvePrivBinIgnoresAMASTANPrivBinWithoutMarker(t *testing.T) {
	noProductionTestMarker(t)
	dir := t.TempDir()
	script := writeMockPriv(t, dir, "")
	if err := os.Setenv("AMASTAN_PRIV_BIN", script); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Unsetenv("AMASTAN_PRIV_BIN") })
	if got, want := resolvePrivBin(), diskencrypt.DefaultPrivBin; got != want {
		t.Fatalf("without marker: got %q want fixed production path %q", got, want)
	}
	if privBinForTest != "" {
		t.Fatalf("privBinForTest must only be set from _test.go hooks, got %q", privBinForTest)
	}
}

func TestResolvePrivBinHonoursGatedEnvWithMarker(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	script := writeMockPriv(t, dir, "")
	if err := os.Setenv("AMASTAN_PRIV_BIN", script); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Unsetenv("AMASTAN_PRIV_BIN") })
	if got := resolvePrivBin(); got != script {
		t.Fatalf("with marker: got %q want gated override %q", got, script)
	}
}

func TestResolvePrivBinTestHookWithoutMarker(t *testing.T) {
	noProductionTestMarker(t)
	dir := t.TempDir()
	script := writeMockPriv(t, dir, "")
	setPrivBinForTest(t, script)
	if got := resolvePrivBin(); got != script {
		t.Fatalf("test hook: got %q want %q", got, script)
	}
}
