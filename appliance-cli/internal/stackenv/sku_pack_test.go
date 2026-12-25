package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSKUEnvUnquotesJavaHeap(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	sku, err := LoadSKUEnv(repo, "community-standard")
	if err != nil {
		t.Fatal(err)
	}
	if sku["JAVA_OPTS_KC_HEAP"] != "-Xms256m -Xmx384m" {
		t.Fatalf("JAVA_OPTS_KC_HEAP=%q", sku["JAVA_OPTS_KC_HEAP"])
	}
	if sku["SWG_SKU"] != "community" {
		t.Fatalf("SWG_SKU=%q", sku["SWG_SKU"])
	}
}

func TestSKUEnvWritesWithoutEmbeddedQuotes(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	sku, err := LoadSKUEnv(repo, "community-standard")
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "out.env")
	if err := MergeDotenv(dest, SecretVars{}, sku); err != nil {
		t.Fatal(err)
	}
	round, err := ParseDotenv(dest)
	if err != nil {
		t.Fatal(err)
	}
	if round["JAVA_OPTS_KC_HEAP"] != "-Xms256m -Xmx384m" {
		t.Fatal(round["JAVA_OPTS_KC_HEAP"])
	}
}

func TestDeployPackFromWizard(t *testing.T) {
	if DeployPackFromWizard("community-lite") != "lite" {
		t.Fatal()
	}
	if DeployPackFromWizard("community-standard") != "community" {
		t.Fatal()
	}
}

func TestCommunityComposeLitePack(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	if os.Getenv("AMASTAN_DOCKER_BIN") != "" {
		return
	}
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	install := LinkInstallRootForTest(t, repo)
	cmd, err := CommunityComposeCmd(install, "community-lite")
	if err != nil {
		t.Fatal(err)
	}
	wantFiles := []string{
		"compose/community/appliance-services.yml",
		"compose/community/appliance-product-profiles.yml",
		"compose/community/appliance-ha-deps.yml",
		"compose/archive/docker-compose.ha-data.yml",
		"compose/packs/lite-pack.yml",
		"compose/packs/lite-ml-pin.yml",
		"third_party/goblin/deploy/appliance/goblin.compose.yml",
	}
	for _, f := range wantFiles {
		if !strings.Contains(cmd, f) {
			t.Fatalf("community lite argv missing %s: %s", f, cmd)
		}
	}
	if strings.Contains(cmd, "lab-appliance") {
		t.Fatal(cmd)
	}
	if !strings.Contains(cmd, "--profile appliance") || !strings.Contains(cmd, "--profile mod-rbi") {
		t.Fatal(cmd)
	}
	if strings.Contains(cmd, "--profile mail") {
		t.Fatalf("lite pack must not enable mail profile: %s", cmd)
	}
}
