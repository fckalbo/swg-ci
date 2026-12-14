package setup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

func applyProductRepoRoot(t *testing.T) (installRoot string, dotenv string) {
	t.Helper()
	repo, err := stackenv.FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	stackenv.AssertRepoDotenvAbsent(t, repo)
	installRoot = stackenv.LinkInstallRootForTest(t, repo)
	dotenv = filepath.Join(t.TempDir(), "setup-apply-test.env")
	return installRoot, dotenv
}

func applyFixtureEnv(t *testing.T, dir string) {
	t.Helper()
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	stateRoot := filepath.Join(dir, "state-root")
	t.Setenv("AMASTAN_DISK_ENCRYPT_ROOT", stateRoot)
	st := diskencrypt.State{
		SetupDone: true,
		Steps: map[string]diskencrypt.StepRecord{
			diskencrypt.StepFinalize: {CompletedAt: time.Now().UTC()},
		},
	}
	if err := diskencrypt.SaveState(stateRoot, st); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_APPLY_STATEDIR", filepath.Join(dir, "statedir"))
	t.Setenv("AMASTAN_SETUP_APPLY_FAKE", "1")
	t.Setenv("AMASTAN_SETUP_ADMIN_PASSWORD", "CorrectHorseBattery1")
	repo, dotenv := applyProductRepoRoot(t)
	stackenv.InstallFakeReleaseEnvForTest(t)
	t.Setenv("AMASTAN_INSTALL_ROOT", repo)
	t.Setenv("AMASTAN_DOTENV_FORCE", dotenv)
	t.Setenv("AMASTAN_RUNTIME_ENV_FORCE", filepath.Join(dir, "runtime.env"))
	t.Setenv("AMASTAN_SETUP_DONE", filepath.Join(dir, "setup.done"))
	t.Setenv("AMASTAN_CONSOLE_PASSWORD_STAGING", filepath.Join(dir, "console-password.staging"))
	t.Setenv("AMASTAN_CONSOLE_PASSWORD_HASH", filepath.Join(dir, "console-password.argon2"))
}
