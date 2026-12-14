package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// installSecretsCheckingDocker puts a fake docker in place that, for `compose … config`, does
// what the real one does with the required env_file entries: it fails when a per-service
// secrets file is missing from the project directory. Each call is logged with what it found.
func installSecretsCheckingDocker(t *testing.T, dir string) string {
	t.Helper()
	binDir := filepath.Join(dir, "fakebin-secrets")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "compose-config-secrets.log")
	var names []string
	for _, f := range stackenv.ServiceSecretFiles {
		names = append(names, f.Name)
	}
	script := fmt.Sprintf(`#!/bin/sh
is_config=0
for a in "$@"; do
  if [ "$a" = "config" ]; then is_config=1; fi
done
if [ "$1" != "compose" ] || [ "$is_config" = 0 ]; then exit 0; fi
missing=""
for f in %s; do
  if [ ! -f "secrets/$f" ] || [ -L "secrets/$f" ]; then missing="$missing $f"; fi
done
echo "config cwd=$(pwd -P) missing=[$missing]" >>%q
if [ -n "$missing" ]; then
  echo "env file $(pwd -P)/secrets/${missing# } not found" >&2
  exit 1
fi
exit 0
`, strings.Join(names, " "), log)
	fake := filepath.Join(binDir, "docker")
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_DOCKER_BIN", fake)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func secretsDirListing(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return "(no directory)"
	}
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %s %d %d\n", e.Name(), info.Mode(), info.Size(), info.ModTime().UnixNano())
	}
	return b.String()
}

// A new install has no /opt/amastan/secrets/*.env until something writes them. Setup renders
// the compose files (`docker compose config -q`) right after it installs the stack .env, long
// before the first stack start: the dotenv step must have written the three files by then.
func TestFullApplyWritesServiceSecretsBeforeComposeValidate(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	installRoot := stackenv.InstallRoot()
	repo, err := stackenv.FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	repoSecrets := filepath.Join(repo, stackenv.ServiceSecretsDirName)
	repoBefore := secretsDirListing(t, repoSecrets)
	if entries, _ := os.ReadDir(stackenv.ServiceSecretsDir(installRoot)); len(entries) != 0 {
		t.Fatalf("the test install root must start without secrets files, has %d", len(entries))
	}
	log := installSecretsCheckingDocker(t, dir)

	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatalf("Setup apply on an install root without secrets files: %v", err)
	}

	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("compose config was never called: %v", err)
	}
	wantRoot, err := filepath.EvalSymlinks(installRoot)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	for _, line := range lines {
		if line != "config cwd="+wantRoot+" missing=[]" {
			t.Fatalf("compose config ran before the per-service secrets files were in the install root: %q", line)
		}
	}

	// The files hold what the installed stack .env holds.
	env, err := stackenv.ParseDotenv(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if env["CERT_ROTATOR_API_TOKEN"] == "" || env["MONGODB_ROOT_PASSWORD"] == "" {
		t.Fatal("the installed .env has no generated rotator token / mongo password")
	}
	rot, err := os.ReadFile(filepath.Join(stackenv.ServiceSecretsDir(installRoot), "cert-rotator.env"))
	if err != nil {
		t.Fatal(err)
	}
	if string(rot) != "CERT_ROTATOR_API_TOKEN="+env["CERT_ROTATOR_API_TOKEN"]+"\n" {
		t.Fatal("secrets/cert-rotator.env does not match the installed .env")
	}
	mongo, err := os.ReadFile(filepath.Join(stackenv.ServiceSecretsDir(installRoot), "mongodb.env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mongo), "MONGODB_ROOT_PASSWORD="+env["MONGODB_ROOT_PASSWORD"]+"\n") {
		t.Fatal("secrets/mongodb.env does not match the installed .env")
	}
	for _, f := range stackenv.ServiceSecretFiles {
		st, err := os.Lstat(filepath.Join(stackenv.ServiceSecretsDir(installRoot), f.Name))
		if err != nil {
			t.Fatal(err)
		}
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want a regular file 0600", f.Name, st.Mode())
		}
	}

	// Nothing went to the checkout the test install root is linked from.
	if after := secretsDirListing(t, repoSecrets); after != repoBefore {
		t.Fatalf("Setup apply in a test install root changed the checkout's secrets/:\nbefore:\n%s\nafter:\n%s", repoBefore, after)
	}
}
