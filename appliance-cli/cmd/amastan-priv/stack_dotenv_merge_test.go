package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// After setup.done, stack-dotenv-install still refuses a full staging install.
// stack-dotenv-merge-missing is the supported upgrade path: add missing generated keys only.
func TestStackDotenvMergeMissingAllowedAfterSetupDone(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)

	liveRoot := filepath.Join(dir, "root")
	etc := filepath.Join(liveRoot, "etc", "amastan")
	opt := filepath.Join(liveRoot, "opt", "amastan")
	_ = os.MkdirAll(etc, 0o755)
	_ = os.MkdirAll(opt, 0o755)
	_ = os.WriteFile(filepath.Join(etc, "setup.done"), []byte("ok\n"), 0o644)
	envPath := filepath.Join(opt, ".env")
	_ = os.WriteFile(envPath, []byte("REDIS_PASSWORD=keep\nENVIRONMENT=production\nSWG_MGMT_IP=10.0.0.1\nSWG_DATA_IP=10.0.0.2\n"), 0o600)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", liveRoot)
	t.Setenv("AMASTAN_DOTENV_FORCE", envPath)

	if err := liveStackDotenvInstall("/run/amastan/setup-dotenv.staging"); err == nil {
		t.Fatal("stack-dotenv-install must still refuse after setup.done")
	}
	if err := priv.Parse(priv.VerbStackDotenvMergeMissing, nil); err != nil {
		t.Fatalf("Parse merge-missing: %v", err)
	}
	if err := liveStackDotenvMergeMissing(); err != nil {
		t.Fatal(err)
	}
	vars, err := stackenv.ParseDotenv(envPath)
	if err != nil {
		t.Fatal(err)
	}
	key := vars["AUDIT_CHAIN_SIGNING_KEY"]
	if len(key) < 32 {
		t.Fatal("merge-missing did not add AUDIT_CHAIN_SIGNING_KEY")
	}
	if vars["REDIS_PASSWORD"] != "keep" {
		t.Fatal("merge-missing changed REDIS_PASSWORD")
	}

	// Existing key never changes, whatever staging value a caller might invent.
	evil := filepath.Join(dir, "evil.env")
	_ = os.WriteFile(evil, []byte("AUDIT_CHAIN_SIGNING_KEY="+strings.Repeat("z", 40)+"\n"), 0o600)
	if err := liveStackDotenvInstall(evil); err == nil {
		t.Fatal("full install after setup.done must remain refused")
	}
	if err := liveStackDotenvMergeMissing(); err != nil {
		t.Fatal(err)
	}
	vars2, _ := stackenv.ParseDotenv(envPath)
	if vars2["AUDIT_CHAIN_SIGNING_KEY"] != key {
		t.Fatal("existing AUDIT_CHAIN_SIGNING_KEY was changed")
	}
}

func TestStackDotenvMergeMissingDoesNotLogSecretValue(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)

	liveRoot := filepath.Join(dir, "root")
	etc := filepath.Join(liveRoot, "etc", "amastan")
	opt := filepath.Join(liveRoot, "opt", "amastan")
	_ = os.MkdirAll(etc, 0o755)
	_ = os.MkdirAll(opt, 0o755)
	_ = os.WriteFile(filepath.Join(etc, "setup.done"), []byte("ok\n"), 0o644)
	envPath := filepath.Join(opt, ".env")
	_ = os.WriteFile(envPath, []byte("ENVIRONMENT=production\n"), 0o600)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", liveRoot)
	t.Setenv("AMASTAN_DOTENV_FORCE", envPath)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	runErr := liveStackDotenvMergeMissing()
	os.Stdout, os.Stderr = oldOut, oldErr
	w.Close()
	printed, _ := io.ReadAll(r)
	if runErr != nil {
		t.Fatal(runErr)
	}
	vars, _ := stackenv.ParseDotenv(envPath)
	key := vars["AUDIT_CHAIN_SIGNING_KEY"]
	if key == "" {
		t.Fatal("expected key to be added")
	}
	if strings.Contains(string(printed), key) {
		t.Fatal("signing key value appeared in process output")
	}
}
