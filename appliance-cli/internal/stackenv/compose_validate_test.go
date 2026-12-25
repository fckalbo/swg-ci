package stackenv

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func composeJSONHasService(j []byte, name string) (bool, error) {
	var doc struct {
		Services map[string]json.RawMessage `json:"services"`
	}
	if err := json.Unmarshal(j, &doc); err != nil {
		return false, err
	}
	_, ok := doc.Services[name]
	return ok, nil
}

func dockerComposeAvailable() bool {
	if os.Getenv("AMASTAN_DOCKER_BIN") != "" {
		return true
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	cmd := exec.Command("docker", "compose", "version")
	return cmd.Run() == nil
}

func prepareCommunityComposeEnv(t *testing.T, installRoot, wizardPack string) (SecretVars, string) {
	t.Helper()
	if os.Getenv("AMASTAN_DOCKER_BIN") == "" {
		if _, err := exec.LookPath("docker"); err != nil {
			t.Skip("docker not installed")
		}
		if !dockerComposeAvailable() {
			t.Skip("docker not installed")
		}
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
	sku, err := LoadSKUEnv(installRoot, wizardPack)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range sku {
		gen[k] = v
	}
	installFakeReleaseEnv(t, &gen)
	if err := MergeReleaseEnv(gen); err != nil {
		t.Fatal(err)
	}
	if err := PrepareGoblinApplianceForSetup(installRoot, "192.0.2.10", "192.0.2.11", gen); err != nil {
		t.Fatal(err)
	}
	if err := EnsureComposeInterpolation(installRoot, gen); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(t.TempDir(), ".env")
	installStackDotenvForTest(t, installRoot, envFile, gen)
	return gen, envFile
}

func TestComposeConfigRequiresAdminHash(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	AssertRepoDotenvAbsent(t, repo)
	installRoot := LinkInstallRootForTest(t, repo)
	_, envFile := prepareCommunityComposeEnv(t, installRoot, "community-standard")
	cmd, err := CommunityComposeCmd(installRoot, "community-standard")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateComposeConfig(installRoot, cmd, envFile); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".env")); err == nil {
		t.Fatal("compose validate must not create repo checkout .env")
	}
	gen2, _ := ParseDotenv(envFile)
	delete(gen2, "ADMIN_PASSWORD_HASH")
	if err := MergeDotenv(envFile, SecretVars{}, gen2); err != nil {
		t.Fatal(err)
	}
	err = ValidateComposeConfig(installRoot, cmd, envFile)
	if err == nil || !strings.Contains(err.Error(), "compose config") {
		t.Fatalf("want missing ADMIN_PASSWORD_HASH failure, got %v", err)
	}
}

func TestComposeConfigCommunityLiteAndStandard(t *testing.T) {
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
			_, envFile := prepareCommunityComposeEnv(t, installRoot, wizardPack)
			cmd, err := CommunityComposeCmd(installRoot, wizardPack)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateComposeConfig(installRoot, cmd, envFile); err != nil {
				t.Fatal(err)
			}
			j, err := ComposeConfigJSON(installRoot, cmd, envFile)
			if err != nil {
				t.Fatal(err)
			}
			if wizardPack == "community-standard" {
				for _, svc := range []string{"clamav", "mail-engine"} {
					ok, err := composeJSONHasService(j, svc)
					if err != nil {
						t.Fatal(err)
					}
					if !ok {
						t.Fatalf("%s: missing %s with default modules", wizardPack, svc)
					}
				}
			}
			if err := assertCommunityRenderNoMinIO(j); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestComposeConfigGoblinModuleOnOff(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	AssertRepoDotenvAbsent(t, repo)
	installRoot := LinkInstallRootForTest(t, repo)
	wizardPack := "community-lite"
	gen, envFile := prepareCommunityComposeEnv(t, installRoot, wizardPack)
	if strings.TrimSpace(gen["GOBLIN_ENV_FILE"]) == "" {
		t.Fatal("GOBLIN_ENV_FILE required for A2 compose")
	}
	max, _ := strconv.Atoi(gen["GOBLIN_MAX_SESSIONS"])
	if max < 1 || max > 10 {
		t.Fatalf("GOBLIN_MAX_SESSIONS out of cap: %d", max)
	}
	cmdOn, err := CommunityComposeCmd(installRoot, wizardPack)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateComposeConfig(installRoot, cmdOn, envFile); err != nil {
		t.Fatal(err)
	}
	jOn, err := ComposeConfigJSON(installRoot, cmdOn, envFile)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := composeJSONHasService(jOn, "goblin-control")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("goblin on: missing goblin-control")
	}
	t.Setenv("AMASTAN_COMMUNITY_MODULES", "none")
	cmdOff, err := CommunityComposeCmd(installRoot, wizardPack)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateComposeConfig(installRoot, cmdOff, envFile); err != nil {
		t.Fatal(err)
	}
	jOff, err := ComposeConfigJSON(installRoot, cmdOff, envFile)
	if err != nil {
		t.Fatal(err)
	}
	ok, err = composeJSONHasService(jOff, "goblin-control")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("goblin off: goblin-control still present")
	}
}

func TestComposeConfigTestGatedRoot(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "m")
	_ = os.WriteFile(marker, []byte("1"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_INSTALL_ROOT", t.TempDir())
	if InstallRoot() == "/opt/amastan" {
		t.Fatal("expected test install root")
	}
}

func TestCommunityComposeAndModulesFollowsTheResolvedSet(t *testing.T) {
	root, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	const overlay = "compose/community/appliance-ai-guard.yml"
	cmd, mods, err := CommunityComposeAndModules(root, "community", "http", "")
	if err != nil || strings.Contains(cmd, overlay) || strings.Contains(mods, "ai_guard") || !strings.HasPrefix(mods, "core,") {
		t.Fatalf("defaults: %v %q %q", err, cmd, mods)
	}
	cmd, mods, err = CommunityComposeAndModules(root, "community", "http", "core,ai_guard")
	if err != nil || !strings.Contains(cmd, overlay) || mods != "ai_guard,core" && mods != "core,ai_guard" {
		t.Fatalf("on: %v %q %q", err, cmd, mods)
	}
	cmd, _, err = CommunityComposeAndModules(root, "community-lite", "http", "core,ai_guard")
	if err != nil || strings.Contains(cmd, overlay) {
		t.Fatalf("lite must never get the overlay: %v %q", err, cmd)
	}
}
