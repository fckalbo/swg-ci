package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestStackVerbsRefuseAfterSetupDone(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	liveRoot := filepath.Join(dir, "root")
	etc := filepath.Join(liveRoot, "etc", "amastan")
	_ = os.MkdirAll(etc, 0o755)
	_ = os.WriteFile(filepath.Join(etc, "setup.done"), []byte("ok\n"), 0o644)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", liveRoot)

	if err := liveStackDotenvInstall("/run/amastan/setup-dotenv.staging"); err == nil {
		t.Fatal("stack-dotenv-install should refuse")
	}
	if err := liveSetupFinish(); err == nil {
		t.Fatal("setup-finish should refuse")
	}
}
