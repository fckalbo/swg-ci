package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// Setup's stack-dotenv-install creates the appliance id once and hands it to
// the sidecar through the stack .env (licence deployment_id = break-glass appliance_id).
func TestStackDotenvInstallCreatesApplianceID(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available (JWT keypair)")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	liveRoot := filepath.Join(dir, "root")
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", liveRoot)

	// A missing staging file parses as no variables.
	staging := "/run/amastan/amastan-priv-identity-test.missing"
	if err := liveStackDotenvInstall(staging); err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(liveRoot, identity.Path)
	id, err := identity.Read(idPath)
	if err != nil {
		t.Fatal(err)
	}
	env, err := stackenv.ParseDotenv(stackenv.DotEnvPath())
	if err != nil {
		t.Fatal(err)
	}
	if env[identity.DotenvKey] != id {
		t.Fatalf(".env %s=%q, identity file %q", identity.DotenvKey, env[identity.DotenvKey], id)
	}
	// A second Setup apply keeps the same id.
	if err := liveStackDotenvInstall(staging); err != nil {
		t.Fatal(err)
	}
	if again, _ := identity.Read(idPath); again != id {
		t.Fatalf("id changed %q -> %q", id, again)
	}
}
