package setup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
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
	// Production staging pins by MAC (answers Example uses nic0).
	sys := filepath.Join(dir, "sys", "class", "net")
	for nic, mac := range map[string]string{
		"nic0": "52:54:00:10:00:01",
		"ens3": "52:54:00:11:22:33",
		"ens4": "52:54:00:44:55:66",
	} {
		if err := os.MkdirAll(filepath.Join(sys, nic), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sys, nic, "address"), []byte(mac+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan.SetNetplanSysfsRootForTest(sys)
	t.Cleanup(plan.ResetNetplanSysfsRootForTest)
}
