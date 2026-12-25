package stackenv

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func fakeRenderedGoblinDir(t *testing.T, maxSessions string) string {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "appliance.env"), strings.Join([]string{
		"GOBLIN_INSTANCE_ID=goblin-appliance-01",
		"GOBLIN_MAX_SESSIONS=" + maxSessions,
		"GOBLIN_DOCKER_GID=988",
		"GOBLIN_SESSION_IP_RANGE=172.30.0.128/25",
		"GOBLIN_SESSION_SUBNET=172.30.0.0/24",
		"GOBLIN_FIREWALL_HOST_DIR_HOST=" + filepath.Join(dir, "fw"),
		"GOBLIN_TLS_CERT_HOST=" + filepath.Join(dir, "tls.crt"),
		"GOBLIN_OPERATOR_TOKEN=op-secret",
		"GOBLIN_HOP_TOKEN=hop-secret",
		"GOBLIN_OWNER_KEY=owner-secret",
		"GOBLIN_TURN_SECRET=turn-secret",
		"",
	}, "\n"), 0o600)
	writeTestFile(t, filepath.Join(dir, "hop-token"), "hop-secret\n", 0o600)
	writeTestFile(t, filepath.Join(dir, "hop-ca.crt"), "-----BEGIN CERTIFICATE-----\n", 0o644)
	return dir
}

// r1-rc7: the production merge rewrote .env with only the Goblin path keys, so
// compose validate failed on the first missing generated value.
func TestMergeGoblinHostPathsKeepsExistingDotenv(t *testing.T) {
	gob := fakeRenderedGoblinDir(t, "4")
	dotenv := filepath.Join(t.TempDir(), ".env")
	writeTestFile(t, dotenv, "ADMIN_PASSWORD_HASH=$2b$12$abc\nREDIS_PASSWORD=r3dis\nRBI_MAX_SESSIONS=10\nGOBLIN_LICENCE_MAX_SESSIONS=10\n", 0o600)

	if err := MergeGoblinHostPathsIntoDotenv(dotenv, gob); err != nil {
		t.Fatal(err)
	}
	got, err := ParseDotenv(dotenv)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"ADMIN_PASSWORD_HASH":           "$2b$12$abc",
		"REDIS_PASSWORD":                "r3dis",
		"GOBLIN_ENV_FILE":               filepath.Join(gob, "appliance.env"),
		"GOBLIN_SESSION_IP_RANGE":       "172.30.0.128/25",
		"GOBLIN_DOCKER_GID":             "988",
		"GOBLIN_FIREWALL_HOST_DIR_HOST": filepath.Join(gob, "fw"),
		"GOBLIN_HOP_TOKEN_FILE":         "/config/goblin/hop-token",
		"GOBLIN_HOP_CA_FILE":            "/config/goblin/hop-ca.crt",
		"RBI_MAX_SESSIONS":              "4",
		"GOBLIN_LICENCE_MAX_SESSIONS":   "4",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for _, k := range []string{"GOBLIN_OPERATOR_TOKEN", "GOBLIN_HOP_TOKEN", "GOBLIN_OWNER_KEY", "GOBLIN_TURN_SECRET"} {
		if _, ok := got[k]; ok {
			t.Errorf("secret %s copied into project .env", k)
		}
	}
	st, err := os.Stat(dotenv)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf(".env mode %o, want 600", st.Mode().Perm())
	}
}

func TestMergeGoblinHostPathsCapsAtCommunityTen(t *testing.T) {
	gob := fakeRenderedGoblinDir(t, "14")
	dotenv := filepath.Join(t.TempDir(), ".env")
	writeTestFile(t, dotenv, "RBI_MAX_SESSIONS=10\n", 0o600)
	if err := MergeGoblinHostPathsIntoDotenv(dotenv, gob); err != nil {
		t.Fatal(err)
	}
	got, _ := ParseDotenv(dotenv)
	if got["RBI_MAX_SESSIONS"] != "10" {
		t.Fatalf("RBI_MAX_SESSIONS = %q, want 10", got["RBI_MAX_SESSIONS"])
	}
}

func TestMergeGoblinHostPathsRefusesZeroSeats(t *testing.T) {
	gob := fakeRenderedGoblinDir(t, "0")
	dotenv := filepath.Join(t.TempDir(), ".env")
	writeTestFile(t, dotenv, "ADMIN_PASSWORD_HASH=x\n", 0o600)
	err := MergeGoblinHostPathsIntoDotenv(dotenv, gob)
	if err == nil || !strings.Contains(err.Error(), "cannot support RBI sessions") {
		t.Fatalf("want seat error, got %v", err)
	}
	got, _ := ParseDotenv(dotenv)
	if got["ADMIN_PASSWORD_HASH"] != "x" {
		t.Fatal(".env must be left untouched on error")
	}
}

func TestPublishGoblinHopSecretsToSidecarMount(t *testing.T) {
	gob := fakeRenderedGoblinDir(t, "4")
	root := t.TempDir()
	if err := PublishGoblinHopSecrets(gob, root); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"hop-token": 0o600, "hop-ca.crt": 0o644} {
		st, err := os.Stat(filepath.Join(root, "config", "goblin", name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != mode {
			t.Errorf("%s mode %o, want %o", name, st.Mode().Perm(), mode)
		}
	}
}

// The production Apply order, end to end against the real compose files:
// generated .env -> render-appliance-env --out -> merge -> docker compose config.
func TestComposeConfigAfterProductionGoblinMerge(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	AssertRepoDotenvAbsent(t, repo)
	installRoot := LinkInstallRootForTest(t, repo)
	for _, wizardPack := range []string{"community-lite", "community-standard"} {
		t.Run(wizardPack, func(t *testing.T) {
			if !dockerComposeAvailable() {
				t.Skip("docker compose not available")
			}
			gen, err := GenerateSecrets(SecretVars{}, "192.0.2.10", "192.0.2.11")
			if err != nil {
				t.Fatal(err)
			}
			hash, err := HashAdminPassword("CorrectHorseBattery1")
			if err != nil {
				t.Fatal(err)
			}
			gen["ADMIN_PASSWORD_HASH"] = hash
			gen["SWG_MGMT_IP"] = "192.0.2.10"
			gen["SWG_DATA_IP"] = "192.0.2.11"
			sku, err := LoadSKUEnv(installRoot, wizardPack)
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range sku {
				if _, ok := gen[k]; !ok {
					gen[k] = v
				}
			}
			installFakeReleaseEnv(t, &gen)
			if err := MergeReleaseEnv(gen); err != nil {
				t.Fatal(err)
			}
			if err := EnsureComposeInterpolation(installRoot, gen); err != nil {
				t.Fatal(err)
			}
			envFile := filepath.Join(t.TempDir(), ".env")
			installStackDotenvForTest(t, installRoot, envFile, gen)

			gobDir := filepath.Join(t.TempDir(), "goblin")
			cmd := exec.Command("bash", filepath.Join(installRoot, "scripts/goblin/render-appliance-env.sh"), "--fixture", "--out", gobDir) //nolint:gosec
			cmd.Dir = installRoot
			cmd.Env = append(os.Environ(), "SWG_DATA_IP=192.0.2.11", "SWG_MGMT_IP=192.0.2.10", "GOBLIN_FIXTURE_GATEWAY_RESERVE_MIB=4096")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("render: %v: %s", err, out)
			}
			if err := MergeGoblinHostPathsIntoDotenv(envFile, gobDir); err != nil {
				t.Fatal(err)
			}
			composeCmd, err := CommunityComposeCmd(installRoot, wizardPack)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateComposeConfig(installRoot, composeCmd, envFile); err != nil {
				t.Fatal(err)
			}
		})
	}
}
